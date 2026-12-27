package sightings

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/wireless/roam"
)

const (
	journalDir  = "journal"
	dayLayout   = "2006-01-02"
	journalExt  = ".jsonl"
	maxSighting = 64 << 10
)

// Journal is the station sighting history: one
// JSON line per station per collection, in one file per UTC day. Files
// older than the retention are removed when new sightings are appended.
type Journal struct {
	dir       string
	retention time.Duration
	now       func() time.Time
}

// Open returns the sighting history kept in root/journal. A non-positive
// retention keeps seven days.
func Open(root string, retention time.Duration, now func() time.Time) *Journal {
	return OpenDir(filepath.Join(root, journalDir), retention, now)
}

// OpenDir stores sightings directly in dir, independently of the capture cache.
func OpenDir(dir string, retention time.Duration, now func() time.Time) *Journal {
	if retention <= 0 {
		retention = 7 * 24 * time.Hour
	}
	if now == nil {
		now = time.Now
	}
	return &Journal{dir: dir, retention: retention, now: now}
}

// Append adds sightings to their day files and prunes expired days.
func (j *Journal) Append(ctx context.Context, obs []roam.Observation) (err error) {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("snapshot: journal: %w", err)
	}
	if len(obs) == 0 {
		return nil
	}
	if err := disk.PrepareDir(j.dir); err != nil {
		return fmt.Errorf("snapshot: journal: %w", err)
	}
	byDay := map[string][]roam.Observation{}
	for _, o := range obs {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("snapshot: journal: %w", err)
		}
		day := o.At.UTC().Format(dayLayout)
		byDay[day] = append(byDay[day], o)
	}
	// Pruning and recovery must exclude appends by other processes too.
	lock, err := disk.Lock(ctx, filepath.Join(j.dir, ".append.lock"), 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	for day, list := range byDay {
		if err := j.appendDay(ctx, day, list); err != nil {
			return err
		}
	}
	return j.prune()
}

// Read returns the sightings at or after since, optionally only those
// keep accepts, in file order.
func (j *Journal) Read(ctx context.Context, since time.Time, keep func(roam.Observation) bool) ([]roam.Observation, error) {
	var out []roam.Observation
	err := j.Walk(ctx, since, func(o roam.Observation) {
		if keep == nil || keep(o) {
			out = append(out, o)
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Walk visits observations in file order without retaining earlier records.
// A visitor must discard its result on read failure.
func (j *Journal) Walk(ctx context.Context, since time.Time, visit func(roam.Observation)) (err error) {
	var days pinnedDays
	defer func() { err = errors.Join(err, days.close()) }()
	if err := j.pin(ctx, since, &days); err != nil {
		return err
	}
	return days.walk(ctx, since, visit)
}

// Tracks uses the same files and committed offsets for both passes over
// out-of-order samples. The predicate must accept the same rows each time.
func (j *Journal) Tracks(ctx context.Context, since time.Time, params roam.Params, keep func(roam.Observation) bool) (tracks []roam.Track, err error) {
	var days pinnedDays
	defer func() { err = errors.Join(err, days.close()) }()
	if err := j.pin(ctx, since, &days); err != nil {
		return nil, err
	}
	return params.AnalyzeStream(ctx, func(ctx context.Context, visit func(roam.Observation)) error {
		return days.walk(ctx, since, func(o roam.Observation) {
			if keep == nil || keep(o) {
				visit(o)
			}
		})
	})
}

// Days returns the UTC days the journal holds, oldest first.
func (j *Journal) Days() ([]string, error) { return j.days() }

type pinnedDay struct {
	name string
	file *os.File
	end  int64
}

type pinnedDays []pinnedDay

func (days pinnedDays) close() (err error) {
	for _, day := range days {
		err = errors.Join(err, day.file.Close())
	}
	return err
}

func journalContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("snapshot: journal: %w", err)
	}
	return nil
}

func (days pinnedDays) walk(ctx context.Context, since time.Time, visit func(roam.Observation)) error {
	for _, day := range days {
		if err := day.read(ctx, since, visit); err != nil {
			return err
		}
	}
	return journalContext(ctx)
}

// Keep the writer out only while taking a snapshot of the file handles and
// sealed extents. Appends and pruning can continue while callbacks execute.
func (j *Journal) pin(ctx context.Context, since time.Time, days *pinnedDays) (err error) {
	if err := journalContext(ctx); err != nil {
		return err
	}
	if err := disk.CheckPrivate(j.dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	path := filepath.Join(j.dir, ".append.lock")
	_, statErr := os.Lstat(path)
	switch {
	case statErr == nil:
		lock, err := disk.LockShared(ctx, path, 0)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, lock.Close()) }()
	case !errors.Is(statErr, fs.ErrNotExist):
		return fmt.Errorf("snapshot: journal lock: %w", statErr)
	}
	files, err := j.days()
	if err != nil {
		return err
	}
	for _, name := range files {
		if err := journalContext(ctx); err != nil {
			return err
		}
		if t, err := time.Parse(dayLayout, name); err == nil && !t.Add(24*time.Hour).After(since) {
			continue
		}
		f, err := os.Open(filepath.Join(j.dir, name+journalExt))
		if err != nil {
			return fmt.Errorf("snapshot: journal %s: %w", name, err)
		}
		*days = append(*days, pinnedDay{name: name, file: f})
		d := &(*days)[len(*days)-1]
		info, err := f.Stat()
		if err != nil {
			return fmt.Errorf("snapshot: journal %s: %w", name, err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: journal %s", disk.ErrUnsafe, name)
		}
		d.end, err = sealedEnd(f, info.Size())
		if err != nil {
			return err
		}
	}
	// Reading a copied journal must not create a lock file. If the first
	// writer appeared while pinning, none of these extents can be trusted.
	if statErr != nil {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return errors.New("snapshot: journal changed while opening")
		}
	}
	return journalContext(ctx)
}

func (j *Journal) appendDay(ctx context.Context, day string, list []roam.Observation) (err error) {
	f, err := disk.OpenAppend(filepath.Join(j.dir, day+journalExt))
	if err != nil {
		return fmt.Errorf("snapshot: journal: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	start, err := resumeDay(f)
	if err != nil {
		return fmt.Errorf("snapshot: journal %s: %w", day, err)
	}
	// A flush can have succeeded before a later cancellation or short
	// write. Restore the pre-batch extent while still holding the lock.
	defer func() {
		if err != nil {
			err = errors.Join(err, f.Truncate(start), f.Sync())
		}
	}()
	w := bufio.NewWriter(f)
	for _, o := range list {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("snapshot: journal: %w", err)
		}
		line, err := json.Marshal(o)
		if err != nil {
			return fmt.Errorf("snapshot: journal: %w", err)
		}
		if len(line) >= maxSighting {
			return fmt.Errorf("snapshot: journal: record exceeds %d bytes", maxSighting)
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			return fmt.Errorf("snapshot: journal: %w", err)
		}
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("snapshot: journal: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("snapshot: journal: %w", err)
	}
	return nil
}

// Only newline-terminated records are committed. Recover a bounded torn
// tail after an interrupted process without modifying any sealed line.
func resumeDay(f *os.File) (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat day: %w", err)
	}
	if info.Size() == 0 {
		return 0, nil
	}
	r, err := os.Open(f.Name())
	if err != nil {
		return 0, fmt.Errorf("open tail: %w", err)
	}
	defer r.Close()
	other, err := r.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat tail: %w", err)
	}
	if !os.SameFile(info, other) {
		return 0, disk.ErrUnsafe
	}
	end, err := sealedEnd(r, info.Size())
	if err != nil || end == info.Size() {
		return end, err
	}
	if err := f.Truncate(end); err != nil {
		return 0, fmt.Errorf("discard incomplete tail: %w", err)
	}
	return end, nil
}

func sealedEnd(r *os.File, end int64) (int64, error) {
	if end == 0 {
		return 0, nil
	}
	var last [1]byte
	if _, err := r.ReadAt(last[:], end-1); err != nil {
		return 0, fmt.Errorf("read last byte: %w", err)
	}
	if last[0] == '\n' {
		return end, nil
	}
	start := max(0, end-maxSighting)
	tail := make([]byte, end-start)
	if _, err := r.ReadAt(tail, start); err != nil {
		return 0, fmt.Errorf("read tail: %w", err)
	}
	n := bytes.LastIndexByte(tail, '\n') + 1
	if n == 0 && len(tail) == maxSighting {
		return 0, fmt.Errorf("%w: oversized unterminated record", disk.ErrUnsafe)
	}
	return start + int64(n), nil
}

func (day pinnedDay) read(ctx context.Context, since time.Time, visit func(roam.Observation)) error {
	r := bufio.NewReaderSize(io.NewSectionReader(day.file, 0, day.end), maxSighting)
	for line := 1; ; line++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("snapshot: journal: %w", err)
		}
		b, err := r.ReadSlice('\n')
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("snapshot: journal %s line %d: %w", day.name, line, err)
		}
		var o roam.Observation
		if err := json.Unmarshal(b, &o); err != nil {
			return fmt.Errorf("snapshot: journal %s line %d: %w", day.name, line, err)
		}
		if !o.At.Before(since) {
			visit(o)
		}
	}
}

// days lists the journal day names in order.
func (j *Journal) days() ([]string, error) {
	err := disk.CheckPrivate(j.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("snapshot: journal: %w", err)
	}
	entries, err := os.ReadDir(j.dir)
	if err != nil {
		return nil, fmt.Errorf("snapshot: journal: %w", err)
	}
	var out []string
	for _, e := range entries {
		day, ok := strings.CutSuffix(e.Name(), journalExt)
		if _, err := time.Parse(dayLayout, day); ok && err == nil && e.Type().IsRegular() {
			out = append(out, day)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (j *Journal) prune() error {
	days, err := j.days()
	if err != nil {
		return err
	}
	cutoff := j.now().Add(-j.retention).UTC().Format(dayLayout)
	for _, day := range days {
		if day < cutoff {
			if err := os.Remove(filepath.Join(j.dir, day+journalExt)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("snapshot: journal: %w", err)
			}
		}
	}
	return nil
}

package observations_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/observations"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/quality"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
	"github.com/gatework/wireless/vendors/h3c"
)

const (
	replayInterval = 2 * time.Minute
	replayWindow   = 24 * time.Hour
	replayRounds   = int(replayWindow / replayInterval)
	replaySweep    = int(30 * time.Minute / replayInterval)
	replayClients  = 25
)

type replayLab struct {
	path        string
	controllers []device.Device
	vendor      *h3c.Vendor
	opts        trend.Options
}

func newReplayLab(tb testing.TB) (*replayLab, *environment.DB) {
	tb.Helper()
	path, err := environment.Path(tb.TempDir(), "lab")
	if err != nil {
		tb.Fatal(err)
	}
	db, err := environment.OpenWriter(tb.Context(), path, "lab")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := db.Close(); err != nil {
			tb.Error(err)
		}
	})
	return &replayLab{
		path: path,
		controllers: []device.Device{
			{ID: "ac1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform, Site: "office"},
			{ID: "ac2", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: h3c.Platform, Site: "office"},
		},
		vendor: h3c.New(h3c.Options{}),
		opts:   trend.Options{End: epoch.Add(2 * replayWindow), Window: replayWindow, GroupBy: trend.BySite, Quality: quality.DefaultProfile(), Roaming: roam.DefaultParams()},
	}, db
}

// Use a complete command echo and prompt, distinct stations on each AC,
// identical AP names, and changing uptimes so the database stores real bodies.
func (l *replayLab) collection(tb testing.TB, round int) environment.Collection {
	tb.Helper()
	elapsed := time.Duration(round) * replayInterval
	at := epoch.Add(elapsed)
	run := environment.Collection{ID: fmt.Sprintf("watch-%04d", round), Module: "wireless", Started: at, Finished: at.Add(2 * time.Second)}
	for i, d := range l.controllers {
		var raw strings.Builder
		fmt.Fprintf(&raw, "%s\nTotal number of clients: %d\n", h3c.CommandClients, replayClients)
		for n := range replayClients {
			rssi := 35
			if round >= replayRounds && n < replayClients/5 {
				rssi = 15
			}
			fmt.Fprintf(&raw, "MAC address: 0200-5e1%d-%04x\nAP name: lobby\nRadio ID: 1\nSSID: staff\nRSSI: %d\n", i, n+1, rssi)
			fmt.Fprintf(&raw, "Online time: %ddays %dhours %dminutes 0seconds\n\n", elapsed/(24*time.Hour), elapsed/time.Hour%24, elapsed/time.Minute%60)
		}
		prompt := "<" + d.ID + ">"
		raw.WriteString(prompt)
		c := capture.Capture{Host: d.Mgmt, Prompt: prompt, Outputs: []capture.Output{{Command: h3c.CommandClients, RecordedAt: at, Raw: raw.String()}}}
		dims := []evidence.Dimension{wireless.DimensionClients}
		if round%replaySweep == 0 {
			usage := 45
			if round >= replayRounds {
				usage = 75
			}
			ap := fmt.Sprintf("%s\nTotal number of APs: 1\nAP name: lobby\nState: Run\nRadio 1:\n    State: Up\n    Channel usage(%%): %d\n%s", h3c.CommandAccessPoints, usage, prompt)
			c.Outputs = append(c.Outputs, capture.Output{Command: h3c.CommandAccessPoints, RecordedAt: at.Add(time.Second), Raw: ap})
			dims = append(dims, wireless.DimensionAccessPoints)
		}
		member, err := environment.AttestedMember(ops.Receipt(d, l.vendor, dims, c, cache.SourceCollected, nil), c)
		if err != nil {
			tb.Fatal(err)
		}
		run.Devices = append(run.Devices, member)
	}
	return run
}

func (l *replayLab) replay(ctx context.Context, accept func(device.Device, string) bool) (trend.Report, error) {
	h := observations.History{Path: l.path, Targets: l.controllers, Accept: accept}
	return workflow.Trend(ctx, h, l.vendor, l.opts, map[string]bool{"ac1": true, "ac2": true})
}

func (l *replayLab) check(tb testing.TB, r trend.Report, previous, current int) {
	tb.Helper()
	if r.Incomplete || r.Total != 1 || len(r.Groups) != 1 || r.Groups[0].Name != "office" {
		tb.Fatalf("invalid replay: status %s, groups %d, reasons %v/%v", r.ResultStatus(), r.Total, r.Previous.Reasons, r.Current.Reasons)
	}
	group := r.Groups[0]
	stations := replayClients * len(l.controllers)
	for _, w := range []struct {
		rounds   int
		coverage trend.Coverage
		metrics  trend.Metrics
	}{
		{previous, r.Previous, group.Previous},
		{current, r.Current, group.Current},
	} {
		m, c := w.metrics, w.coverage
		apSamples := ((w.rounds + replaySweep - 1) / replaySweep) * len(l.controllers)
		wantHours := float64(stations*(w.rounds-1)) * replayInterval.Hours()
		last := c.Start.Add(time.Duration(w.rounds-1) * replayInterval)
		if (w.rounds-1)%replaySweep == 0 {
			last = last.Add(time.Second)
		}
		if !c.First.Equal(c.Start) || !c.Last.Equal(last) || len(c.Controllers) != len(l.controllers) ||
			len(c.Collections) != w.rounds || c.ClientSamples != w.rounds*len(l.controllers) || c.APSamples != apSamples || c.Skipped != 0 ||
			m.Samples != w.rounds || m.Stations != stations*w.rounds || m.Scored != m.Stations || m.RSSISamples != m.Stations ||
			m.Peak == nil || *m.Peak != stations || m.P95 == nil || *m.P95 != stations || m.Measured != apSamples || m.LoadSamples != apSamples ||
			m.Roams+m.InterAC+m.Reassociations != 0 || math.Abs(m.StationHours-wantHours) > 1e-6 {
			tb.Fatalf("%d rounds, %d batches, %d client samples, %d AP samples: %+v", w.rounds, len(c.Collections), c.ClientSamples, c.APSamples, m)
		}
	}
	if group.Change.Weak == nil || *group.Change.Weak != 20 || group.Change.Busy == nil || *group.Change.Busy != 100 ||
		group.Change.Congested == nil || *group.Change.Congested != 100 {
		tb.Fatalf("unexpected changes: %+v", group.Change)
	}
}

func TestSQLiteTrendDiscardsReplayOnBodyMismatch(t *testing.T) {
	t.Parallel()
	l, db := newReplayLab(t)
	first, last := l.collection(t, 0), l.collection(t, replayRounds)
	for _, run := range []environment.Collection{first, last} {
		if err := db.Save(t.Context(), run); err != nil {
			t.Fatal(err)
		}
	}
	// Damage only the synthetic fixture. Keep the byte length unchanged so
	// replay must reject the digest, even after earlier members succeeded.
	digest := last.Devices[0].Capture.Outputs[0].Digest()
	err := db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), "UPDATE bodies SET body=zeroblob(length(body)) WHERE digest=?", digest)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var visits int
	r, err := l.replay(t.Context(), func(device.Device, string) bool {
		visits++
		return true
	})
	if err == nil || visits < len(l.controllers) || r.Total != 0 || len(r.Groups) != 0 {
		t.Fatalf("bad body yielded evidence: err %v, visits %d, groups %d", err, visits, r.Total)
	}
}

func TestSQLiteTrendDuringPublication(t *testing.T) {
	t.Parallel()
	l, db := newReplayLab(t)
	for _, round := range []int{0, 1, replayRounds, replayRounds + 1} {
		if err := db.Save(t.Context(), l.collection(t, round)); err != nil {
			t.Fatal(err)
		}
	}
	// Pause publication after writing the first member of a new collection.
	// Commit between two member reads once the analyzer has pinned its list.
	run := l.collection(t, replayRounds+2)
	members := run.Devices
	run.Devices = nil
	ready, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		done <- db.SaveStream(ctx, run, func(yield func(environment.Member, error) bool) {
			if !yield(members[0], nil) {
				return
			}
			close(ready)
			select {
			case <-ctx.Done():
			case <-resume:
				yield(members[1], nil)
			}
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("writer stopped before first member: %v", err)
	}
	var committed bool
	var writeErr error
	first, err := l.replay(t.Context(), func(device.Device, string) bool {
		if !committed {
			close(resume)
			writeErr = <-done
			committed = true
		}
		return true
	})
	if !committed {
		cancel()
		writeErr = <-done
	}
	if err != nil || writeErr != nil || !committed {
		t.Fatalf("interleaved read: %v, write: %v", err, writeErr)
	}
	l.check(t, first, 2, 2)
	next, err := l.replay(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	l.check(t, next, 2, 3)
}

func TestSQLiteTrendCancellationAndRecovery(t *testing.T) {
	t.Parallel()
	l, db := newReplayLab(t)
	for _, round := range []int{0, 1, replayRounds, replayRounds + 1} {
		if err := db.Save(t.Context(), l.collection(t, round)); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var visits int
	r, err := l.replay(ctx, func(device.Device, string) bool {
		visits++
		if visits == 3 {
			cancel()
		}
		return true
	})
	if !errors.Is(err, context.Canceled) || visits != 3 || r.Total != 0 || len(r.Groups) != 0 {
		t.Fatalf("canceled replay: err %v, visits %d, groups %d", err, visits, r.Total)
	}
	if err := db.Save(t.Context(), l.collection(t, replayRounds+2)); err != nil {
		t.Fatal(err)
	}
	next, err := l.replay(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	l.check(t, next, 2, 3)
}

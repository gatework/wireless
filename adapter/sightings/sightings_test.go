package sightings_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/sightings"
	"github.com/gatework/wireless/roam"
)

func TestJournal(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	j := sightings.Open(root, 48*time.Hour, func() time.Time { return now })
	m, _ := wireless.ParseMAC("0200-5e10-0001")
	other, _ := wireless.ParseMAC("0200-5e10-0002")
	old := roam.Observation{At: now.AddDate(0, 0, -5), MAC: m, AP: "old"}
	if err := j.Append(t.Context(), []roam.Observation{old}); err != nil {
		t.Fatal(err)
	}
	obs := []roam.Observation{
		{At: now.Add(-time.Hour), Host: "198.51.100.1", MAC: m, AP: "A", RSSI: 30},
		{At: now, Host: "198.51.100.1", MAC: m, AP: "B", RSSI: 22},
		{At: now, Host: "198.51.100.1", MAC: other, AP: "B"},
	}
	if err := j.Append(t.Context(), obs); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "journal", "2026-11-14.jsonl")); !os.IsNotExist(err) {
		t.Errorf("expired day kept: %v", err)
	}
	got, err := j.Read(t.Context(), now.Add(-2*time.Hour), func(o roam.Observation) bool { return o.MAC == m })
	if err != nil || len(got) != 2 || got[1].AP != "B" || got[1].RSSI != 22 {
		t.Fatalf("read = %+v, %v", got, err)
	}
}

func TestJournalStream(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	j := sightings.Open(root, 0, time.Now)
	now := time.Now().UTC()
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	if err := j.Append(t.Context(), []roam.Observation{{At: now, MAC: mac}}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "journal", now.Format("2006-01-02")+".jsonl")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.WriteString("{"); err != nil {
		t.Fatal(err)
	}
	got, err := j.Read(t.Context(), now, nil)
	if err != nil || len(got) != 1 {
		t.Fatalf("torn tail: %v, %v", got, err)
	}
	if _, err = f.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	if _, err = j.Read(t.Context(), now, nil); err == nil {
		t.Fatal("accepted corrupt line")
	}
}

func TestConcurrentAppend(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	now := time.Now().UTC()
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	obs := make([]roam.Observation, 120)
	for i := range obs {
		obs[i] = roam.Observation{At: now, Host: "198.51.100.1", MAC: mac, AP: "test"}
	}
	done := make(chan error, 3)
	for range 3 {
		go func() { done <- sightings.Open(root, 0, time.Now).Append(t.Context(), obs) }()
	}
	for range 3 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	got, err := sightings.Open(root, 0, time.Now).Read(t.Context(), now, nil)
	if err != nil || len(got) != 3*len(obs) {
		t.Fatalf("concurrent writes: %d entries, %v", len(got), err)
	}
}

func TestRestartAfterInterruptedWrite(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	root := t.TempDir()
	j := sightings.Open(root, 0, func() time.Time { return now })
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	before := roam.Observation{At: now, MAC: mac, AP: "before"}
	after := roam.Observation{At: now.Add(time.Minute), MAC: mac, AP: "after"}
	if err := j.Append(t.Context(), []roam.Observation{before}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "journal", "2026-11-19.jsonl")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"t":"2026-11`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	restart := sightings.Open(root, 0, func() time.Time { return now })
	if err := restart.Append(t.Context(), []roam.Observation{after}); err != nil {
		t.Fatal(err)
	}
	got, err := restart.Read(t.Context(), now, nil)
	if err != nil || len(got) != 2 || got[0].AP != "before" || got[1].AP != "after" {
		t.Fatalf("after restart: %v, %v", got, err)
	}
}

func TestOversizeRecordDoesNotPoisonDay(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	j := sightings.Open(t.TempDir(), 0, nil)
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	obs := []roam.Observation{{At: now, MAC: mac, AP: "initial"}}
	if err := j.Append(t.Context(), obs); err != nil {
		t.Fatal(err)
	}
	rows := make([]roam.Observation, 128)
	for i := range rows {
		rows[i] = obs[0]
	}
	rows[len(rows)-1].AP = strings.Repeat("X", 64<<10)
	if err := j.Append(t.Context(), rows); err == nil {
		t.Fatal("writer accepted unreadable record")
	}
	got, err := j.Read(t.Context(), now, nil)
	if err != nil || len(got) != 1 || got[0].AP != "initial" {
		t.Fatalf("failed batch changed history: %d, %v", len(got), err)
	}
}

func TestReplayPinsTwoPassesWithoutBlockingAppend(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	j := sightings.Open(t.TempDir(), 0, func() time.Time { return at })
	mac, _ := wireless.ParseMAC("0200-5e10-0001")
	row := func(offset int, ap string) roam.Observation {
		return roam.Observation{At: at.Add(time.Duration(offset) * time.Minute), MAC: mac, Host: "192.0.2.1", AP: ap}
	}
	if err := j.Append(t.Context(), []roam.Observation{row(1, "B"), row(0, "A")}); err != nil {
		t.Fatal(err)
	}
	visits := 0
	tracks, err := j.Tracks(t.Context(), at, roam.DefaultParams(), func(o roam.Observation) bool {
		visits++
		if visits == 1 {
			if err := j.Append(t.Context(), []roam.Observation{row(2, "C")}); err != nil {
				t.Fatal(err)
			}
		}
		return true
	})
	if err != nil || len(tracks) != 1 || tracks[0].Sightings != 2 || visits != 4 {
		t.Fatalf("changed between scans: visits=%d, tracks=%v, err=%v", visits, tracks, err)
	}
	all, err := j.Read(t.Context(), at, nil)
	if err != nil || len(all) != 3 {
		t.Fatalf("subsequent read: %v %v", all, err)
	}
}

package configindex_test

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/adapter/configindex"
	"github.com/gatework/wireless/vendors/h3c"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testBatch(t *testing.T) environment.Collection {
	t.Helper()
	raw, err := os.ReadFile("testdata/config.txt")
	check(t, err)
	d := device.Device{ID: "ac", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: h3c.Platform}.Normalize()
	at := time.Now().UTC().Add(-time.Minute)
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandConfiguration, Raw: string(raw), RecordedAt: at, CollectionID: "physical", Identity: cache.IdentityMatched}}}
	r := ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionConfiguration}, c, cache.SourceCollected, nil)
	m, err := environment.AttestedMember(r, c)
	check(t, err)
	return environment.Collection{Module: "wireless", ID: "one", Started: at, Finished: at.Add(time.Second), Devices: []environment.Member{m}}
}

func counts(t *testing.T, path string, queries map[string]int) {
	t.Helper()
	check(t, environment.Read(t.Context(), path, func(db *sql.DB) error {
		for q, want := range queries {
			var got int
			if err := db.QueryRowContext(t.Context(), q).Scan(&got); err != nil {
				return err
			}
			if got != want {
				t.Errorf("%s = %d, want %d", q, got, want)
			}
		}
		return nil
	}))
}

func TestPublishConfiguration(t *testing.T) {
	t.Parallel()
	ctx, root, c := t.Context(), t.TempDir(), testBatch(t)
	check(t, configindex.Attach(ctx, &c.Devices[0]))
	for range 2 {
		check(t, environment.Publish(ctx, root, "lab", c))
	}
	path := filepath.Join(root, "lab.sqlite")
	public := filepath.Join(root, "public.sqlite")
	check(t, environment.Export(ctx, path, public, false))
	counts(t, public, map[string]int{"SELECT count(*) FROM sqlite_schema WHERE name LIKE 'wireless_config_%'": 0})
	counts(t, path, map[string]int{
		"SELECT count(*) FROM wireless_config_evidence WHERE decode_status='complete' AND receipt_status='complete' AND version=1 AND object_count=(SELECT count(*) FROM wireless_config_objects)": 1,
		"SELECT count(*) FROM wireless_config_evidence JOIN observations USING(collection_id,device_key,observation_id) WHERE wireless_config_evidence.body_sha256<>''":                            1,
		"SELECT count(DISTINCT kind) FROM wireless_config_objects":                                                                             12,
		"SELECT count(*) FROM wireless_config_objects WHERE line<=0 OR detail LIKE '%SENTINEL%'":                                               0,
		"SELECT count(*) FROM wireless_config_objects WHERE kind='ap' AND name='AP1' AND model='M' AND json_extract(detail,'$.group')='floor'": 1,
		"SELECT count(*) FROM wireless_config_objects WHERE kind='radio'":                                                                      3,
		"SELECT count(*) FROM wireless_config_objects WHERE kind='binding' AND name='corp' AND radio_id=1":                                     2,
		"SELECT count(*) FROM wireless_config_objects WHERE kind='template' AND detail LIKE '%Corporate%' AND detail LIKE '%192.0.2.7%'":       1,
	})
}

func TestRebuildLegacyBatch(t *testing.T) {
	t.Parallel()
	ctx, root, c := t.Context(), t.TempDir(), testBatch(t)
	r := &c.Devices[0].Receipt
	r.Dimensions[0].Status = evidence.StatusPartial
	r.Failure = failure.CodeIncomplete
	check(t, environment.Publish(ctx, root, "lab", c))
	path := filepath.Join(root, "lab.sqlite")
	ref := environment.CollectionRef{Environment: "lab", Module: "wireless", ID: c.ID}
	for range 2 {
		check(t, configindex.Rebuild(ctx, path, ref))
	}
	got, err := environment.PinnedMember(ctx, path, ref, r.DeviceKey())
	check(t, err)
	if got.Receipt.Dimensions[0].Status != evidence.StatusPartial || got.Capture.Outputs[0].Raw != c.Devices[0].Capture.Outputs[0].Raw {
		t.Fatal("rebuild changed evidence")
	}
	counts(t, path, map[string]int{"SELECT count(*) FROM wireless_config_evidence WHERE decode_status='complete' AND receipt_status='partial' AND object_count>0": 1})
	latest := testBatch(t)
	latest.ID = "two"
	check(t, environment.Publish(ctx, root, "lab", latest))
	policy := environment.Retention{Modules: []string{"wireless"}, FullDays: 7, DailyDays: 30}
	now := c.Started.AddDate(0, 0, 60)
	pre, err := environment.PreviewHistory(ctx, path, "lab", policy, now)
	check(t, err)
	backup := filepath.Join(root, "backup.sqlite")
	check(t, environment.Export(ctx, path, backup, true))
	post, err := environment.PruneHistory(ctx, path, "lab", backup, policy, now, pre.Digest)
	check(t, err)
	if post.Removed != 1 {
		t.Fatal(post)
	}
	counts(t, path, map[string]int{"SELECT count(*) FROM wireless_config_evidence": 0, "SELECT count(*) FROM wireless_config_objects": 0})
}

func TestIndexFailureRollsBackBatch(t *testing.T) {
	t.Parallel()
	ctx, root, c := t.Context(), t.TempDir(), testBatch(t)
	check(t, configindex.Attach(ctx, &c.Devices[0]))
	check(t, environment.Publish(ctx, root, "lab", c))
	c.ID = "two"
	write := c.Devices[0].Index
	injected := errors.New("index failure")
	c.Devices[0].Index = func(ctx context.Context, tx *sql.Tx, id string) error {
		if err := write(ctx, tx, id); err != nil {
			return err
		}
		return injected
	}
	if err := environment.Publish(ctx, root, "lab", c); !errors.Is(err, injected) {
		t.Fatal(err)
	}
	counts(t, filepath.Join(root, "lab.sqlite"), map[string]int{
		"SELECT count(*) FROM collections":                                       1,
		"SELECT count(*) FROM wireless_config_evidence":                          1,
		"SELECT count(*) FROM wireless_config_objects WHERE collection_id='two'": 0})
}

func TestAttachRequiresVerifiedConfiguration(t *testing.T) {
	t.Parallel()
	c := testBatch(t)
	m := c.Devices[0]
	m.Capture.Outputs[0].Raw += "tampered"
	if err := configindex.Attach(t.Context(), &m); err == nil || m.Index != nil {
		t.Fatalf("unverified capture accepted: %v", err)
	}
	m.Receipt.Dimensions = nil
	check(t, configindex.Attach(t.Context(), &m))
	if m.Index != nil {
		t.Fatal("indexed an unrelated dimension")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := configindex.Attach(ctx, &m); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

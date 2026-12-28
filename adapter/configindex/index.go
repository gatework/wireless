// Package configindex stores rebuildable configuration facts in the same
// transaction as their private wireless evidence. It never registers exports.
package configindex

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
	"github.com/gatework/wireless/vendors/h3c"
)

//go:embed schema.sql
var schema string

// Version identifies the semantics of the private configuration rows.
const Version = 1

type issue struct {
	Code  string `json:"code"`
	Line  int    `json:"line,omitempty"`
	Count int    `json:"count,omitempty"`
}

type projection struct {
	key               string
	position          int
	proof             cache.CommandReceipt
	original, decoded evidence.Status
	issues            []issue
	objects           []object
}

// Attach prepares rows for a verified member. Parsing happens before the
// writer lock. The callback owns only metadata and serialized facts.
func Attach(ctx context.Context, m *environment.Member) error {
	p, err := prepare(ctx, m)
	if err != nil || p.original == evidence.StatusUnset {
		return err
	}
	if m.Index != nil {
		return errors.New("wireless: member already has an index")
	}
	m.Index = p.write
	return nil
}

func prepare(ctx context.Context, m *environment.Member) (projection, error) {
	var p projection
	for _, dim := range m.Receipt.Dimensions {
		if dim.Dimension != wireless.DimensionConfiguration || dim.Status == evidence.StatusNotRequested {
			continue
		}
		if p.original != evidence.StatusUnset {
			return projection{}, environment.ErrUnattestedCommand
		}
		p = projection{key: m.Receipt.DeviceKey(), original: dim.Status, decoded: evidence.StatusFailed,
			position: -1, issues: []issue{}, proof: cache.CommandReceipt{Source: dim.Source, Identity: dim.Identity}}
		if err := p.decode(ctx, m, dim); err != nil {
			return projection{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return projection{}, fmt.Errorf("wireless: prepare configuration: %w", err)
	}
	return p, nil
}

func (p *projection) decode(ctx context.Context, m *environment.Member, dim cache.DimensionReceipt) error {
	if code := controller.ReceiptFailure(m.Receipt); code != "" {
		p.issues = append(p.issues, issue{Code: string(code)})
		return nil
	}
	eligible := dim.Status.Complete() || controller.ReplayableConfiguration(m.Receipt, dim)
	if !eligible || dim.HasFallback() || !dim.MatchesCommand(h3c.CommandConfiguration) {
		code := string(m.Receipt.Failure)
		if code == "" {
			code = "configuration_unavailable"
		}
		p.issues = append(p.issues, issue{Code: code})
		return nil
	}
	proofs, err := environment.MatchCommands(m.Receipt, m.Capture)
	if err != nil {
		return err
	}
	p.position = slices.Index(proofs, dim.Commands[0])
	if p.position < 0 || m.Device.Platform != h3c.Platform {
		return environment.ErrUnattestedCommand
	}
	p.proof = proofs[p.position]
	if p.proof.Failure != "" || p.proof.ObservedAt.After(time.Now()) {
		p.issues = append(p.issues, issue{Code: "configuration_unverified"})
		return nil
	}
	obs, src := h3c.DecodeConfiguration(ctx, m.Capture.Outputs[p.position])
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("wireless: decode configuration: %w", err)
	}
	p.decoded = obs.Status
	for _, v := range obs.Issues {
		i := issue{Code: v.Code, Count: v.Count}
		if v.Source != nil {
			i.Line = v.Source.Line
		}
		p.issues = append(p.issues, i)
	}
	if !obs.Status.Usable() || len(obs.Facts) != 1 {
		return nil
	}
	return p.build(ctx, &obs.Facts[0], src, m.Device)
}

func (p *projection) write(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("wireless: install configuration tables: %w", err)
	}
	if err := environment.RegisterPrivateIndexes(ctx, tx, "wireless_config_evidence", "wireless_config_objects"); err != nil {
		return err
	}
	var ref *string
	at := ""
	if p.position >= 0 {
		ref = new(environment.ObservationID(id, p.key, p.position))
		at = p.proof.ObservedAt.UTC().Format(time.RFC3339Nano)
	}
	issues, err := json.Marshal(p.issues)
	if err != nil {
		return fmt.Errorf("wireless: encode issues: %w", err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO wireless_config_evidence
 (collection_id,device_key,observation_id,observed_at,body_sha256,source,identity,receipt_status,decode_status,version,issues,object_count)
 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, id, p.key, ref, at, p.proof.Digest, p.proof.Source, p.proof.Identity, p.original, p.decoded, Version, string(issues), len(p.objects)); err != nil {
		return fmt.Errorf("wireless: index configuration evidence: %w", err)
	}
	if len(p.objects) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO wireless_config_objects
 (collection_id,device_key,kind,name,scope,owner,model,radio_id,band,line,detail)
 VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return fmt.Errorf("wireless: prepare configuration index: %w", err)
	}
	defer stmt.Close()
	for _, o := range p.objects {
		if _, err := stmt.ExecContext(ctx, id, p.key, o.kind, o.name, o.scope, o.owner, o.model, o.radio, o.band, o.line, o.detail); err != nil {
			return fmt.Errorf("wireless: index %s: %w", o.kind, err)
		}
	}
	return nil
}

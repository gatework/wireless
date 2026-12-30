package configindex

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

const batchDigest = `SELECT digest FROM collection_hash JOIN collections USING(collection_id)
 WHERE collection_id=? AND module='wireless'`

// Rebuild replaces just the derived configuration rows in one existing private
// wireless batch. This is a local maintenance operation for the database owner.
// It neither advances current observations nor upgrades the original receipts.
func Rebuild(ctx context.Context, path string, ref environment.CollectionRef) (err error) {
	if ref.Module != "wireless" || ref.ID == "" || ref.Environment == "" {
		return environment.ErrReplayUnavailable
	}
	ctx = environment.WithPrivateEnvironment(ctx, ref.Environment)
	var digest string
	indexes := []projection{}
	// Reject a generation change even between two individually verified members.
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		if err := db.QueryRowContext(ctx, batchDigest, ref.ID).Scan(&digest); err != nil {
			return fmt.Errorf("wireless: batch identity: %w", err)
		}
		var err error
		indexes, err = prepareBatch(ctx, db, path, ref)
		return err
	})
	if err != nil || len(indexes) == 0 {
		return err
	}
	writer, err := environment.OpenWriter(ctx, path, ref.Environment)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, writer.Close()) }()
	return writer.Write(ctx, func(tx *sql.Tx) error {
		var current string
		if err := tx.QueryRowContext(ctx, batchDigest, ref.ID).Scan(&current); err != nil {
			return fmt.Errorf("wireless: recheck batch: %w", err)
		}
		if digest != current {
			return environment.ErrGenerationChanged
		}
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return fmt.Errorf("wireless: prepare rebuild: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM wireless_config_evidence WHERE collection_id=?", ref.ID); err != nil {
			return fmt.Errorf("wireless: reset configuration index: %w", err)
		}
		for i := range indexes {
			if err := indexes[i].write(ctx, tx, ref.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

func prepareBatch(ctx context.Context, db *sql.DB, path string, ref environment.CollectionRef) ([]projection, error) {
	var indexes []projection
	keys, err := environment.HandoffKeys(ctx, path, ref)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		m, err := environment.PinnedMemberInView(ctx, db, ref, key)
		if err != nil {
			return nil, err
		}
		p, err := prepare(ctx, &m.Member)
		if err != nil {
			return nil, err
		}
		if p.original != evidence.StatusUnset {
			indexes = append(indexes, p)
		}
	}
	return indexes, nil
}

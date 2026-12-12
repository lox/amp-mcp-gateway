package store

import (
	"context"
	"database/sql"
	"errors"
)

func (s *Store) LoadPhone(ctx context.Context) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT payload FROM approval_phone WHERE id=1").Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.open("approval-phone", b)
}

// SavePhone commits the device change and its audit entry together. A token
// refresh leaves the pinned keys unchanged and needs no new pairing event.
func (s *Store) SavePhone(ctx context.Context, b []byte, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	kind := "phone-paired"
	if b == nil {
		kind = "phone-revoked"
		_, err = tx.ExecContext(ctx, "DELETE FROM approval_phone")
	} else {
		_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO approval_phone VALUES(1,?)", s.seal("approval-phone", b))
	}
	if err != nil {
		return err
	}
	if actor != "" {
		if err := event(ctx, tx, "", kind, actor); err != nil {
			return err
		}
	}
	return tx.Commit()
}

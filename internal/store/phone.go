package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
)

// PhoneReference hides caller-chosen IDs from APNs. Only a signed read can resolve one.
func (s *Store) PhoneReference(code, id string) string {
	return base64.RawURLEncoding.EncodeToString(s.seal("phone-alert:"+code, []byte(id)))
}

func (s *Store) ResolvePhoneReference(code, ref string) (string, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(ref)
	if err != nil {
		return "", err
	}
	id, err := s.open("phone-alert:"+code, b)
	return string(id), err
}

func (s *Store) PendingCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE status='pending' AND expires>unixepoch()`).Scan(&n)
	return n, err
}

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

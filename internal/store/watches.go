package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// WatchOperation binds a callback to the exact operation the caller checked.
// If completion won the race the caller must read the result immediately.
func (s *Store) WatchOperation(ctx context.Context, o Operation, callback []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := s.decode(tx.QueryRowContext(ctx, "SELECT id,status,payload FROM operations WHERE id=?", o.ID))
	if err != nil {
		return err
	}
	if current.Digest != o.Digest || (current.Status != OperationPending && current.Status != OperationReady && current.Status != OperationRunning) {
		return ErrNotPending
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO operation_watches(operation,payload) VALUES(?,?)
 ON CONFLICT(operation) DO UPDATE SET payload=excluded.payload`, o.ID, s.seal("watch:"+o.ID, callback))
	if err != nil {
		return err
	}
	return tx.Commit()
}

// DueWatch returns the next terminal operation, including outcomes recovered on restart.
func (s *Store) DueWatch(ctx context.Context) (id string, callback []byte, attempts int, err error) {
	var payload []byte
	err = s.db.QueryRowContext(ctx, `SELECT w.operation,w.payload,w.attempts FROM operation_watches w JOIN operations o ON o.id=w.operation
 WHERE w.next<=unixepoch() AND o.status NOT IN ('pending','ready','running') ORDER BY w.next,w.rowid LIMIT 1`).Scan(&id, &payload, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, 0, nil
	}
	if err != nil {
		return "", nil, 0, err
	}
	callback, err = s.open("watch:"+id, payload)
	return id, callback, attempts, err
}

// FinishWatch never changes the operation or its dispatch eligibility.
func (s *Store) FinishWatch(ctx context.Context, id string, retry time.Duration) error {
	if retry > 0 {
		_, err := s.db.ExecContext(ctx, "UPDATE operation_watches SET attempts=attempts+1,next=? WHERE operation=?", time.Now().Add(retry).Unix(), id)
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM operation_watches WHERE operation=?", id)
	return err
}

package store

import (
	"bytes"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestWatchesSurviveRestart(t *testing.T) {
	ctx := t.Context()
	s, path, key := testStore(t)
	for _, id := range []string{"unknown", "denied", "expired"} {
		o := operation(id, OperationPending)
		if id == "expired" {
			o.Expires = time.Now().Unix() - 1
		}
		if _, err := s.Submit(ctx, o); err != nil {
			t.Fatal(err)
		}
		if err := s.WatchOperation(ctx, o, []byte("callback-"+id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Decide(ctx, "unknown", "owner", true); err != nil {
		t.Fatal(err)
	}
	if id, _, _, err := s.DueWatch(ctx); err != nil || id != "" {
		t.Fatal("pending or approved operation already notified", err)
	}
	if o, err := s.Claim(ctx); err != nil || o.ID != "unknown" {
		t.Fatal("expected one in-flight operation", err)
	}
	if err := s.Decide(ctx, "denied", "owner", false); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.Claim(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("unexpected dispatch after restart", err)
	}
	seen := map[string]bool{}
	for range 3 {
		id, body, attempts, err := reopened.DueWatch(ctx)
		if err != nil || id == "" || seen[id] || !bytes.Equal(body, []byte("callback-"+id)) || attempts != 0 {
			t.Fatal("missing, duplicate or mismatched callback", err)
		}
		seen[id] = true
		if err := reopened.FinishWatch(ctx, id, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if id, _, _, err := reopened.DueWatch(ctx); err != nil || id != "" {
		t.Fatal("retry ignored delay", err)
	}
}

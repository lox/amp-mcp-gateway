package gateway

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
)

func TestThreadNoticesReachOnlyTheSubmittingThreadOnce(t *testing.T) {
	g, s, _ := fixture(t)
	type notice struct{ thread, message string }
	var sent []notice
	var fail error
	g.NotifyThread = func(_ context.Context, thread, message string) error {
		sent = append(sent, notice{thread, message})
		return fail
	}
	// Outcomes from before the notifier first ran are never announced.
	if _, err := g.submit(t.Context(), input("before-start", "x")); err != nil {
		t.Fatal(err)
	}
	if err := s.Decide(t.Context(), "before-start", "owner", false); err != nil {
		t.Fatal(err)
	}
	if err := g.sendThreadNotices(t.Context()); err != nil || len(sent) != 0 {
		t.Fatalf("initial run sent %v, %v", sent, err)
	}

	runWorker(t, g)
	if _, err := g.submit(t.Context(), input("approved-op", "x")); err != nil {
		t.Fatal(err)
	}
	if err := s.Decide(t.Context(), "approved-op", "owner", true); err != nil {
		t.Fatal(err)
	}
	await(t, s, "approved-op", "succeeded")
	if _, err := g.submit(t.Context(), input("denied-op", "x")); err != nil {
		t.Fatal(err)
	}
	if err := s.Decide(t.Context(), "denied-op", "owner", false); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	// Expiry, another owner's operation, and one that never waited for approval.
	for _, o := range []store.Operation{
		{ID: "expired-op", Status: "pending", Created: now - 10, Expires: now - 1, AmpUserID: "owner", AmpThreadID: demoThreadID},
		{ID: "foreign-op", Status: "pending", Created: now, Expires: now + 60, AmpUserID: "someone-else", AmpThreadID: "T-00000000-0000-0000-0000-000000000002"},
		{ID: "never-pending", Status: "ready", Created: now, Expires: now + 60, AmpUserID: "owner", AmpThreadID: demoThreadID},
	} {
		if _, err := s.Submit(t.Context(), o); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Decide(t.Context(), "foreign-op", "owner", false); err != nil {
		t.Fatal(err)
	}
	await(t, s, "expired-op", "expired")
	await(t, s, "never-pending", "denied")

	if err := g.sendThreadNotices(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"approved-op": "succeeded", "denied-op": "denied", "expired-op": "expired"}
	if len(sent) != len(want) {
		t.Fatalf("sent %d notices, want %d: %v", len(sent), len(want), sent)
	}
	for _, n := range sent {
		if n.thread != demoThreadID {
			t.Fatalf("notice to %s", n.thread)
		}
		matched := false
		for id, status := range want {
			matched = matched || strings.Contains(n.message, "`"+id+"` is now `"+status+"`")
		}
		if !matched || !strings.Contains(n.message, "get_operation") {
			t.Fatalf("unexpected notice %q", n.message)
		}
	}

	// A failed post is not retried, and delivered notices are not repeated.
	fail = errors.New("Amp API returned HTTP 503")
	if _, err := g.submit(t.Context(), input("undelivered", "x")); err != nil {
		t.Fatal(err)
	}
	if err := s.Decide(t.Context(), "undelivered", "owner", false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := g.sendThreadNotices(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(sent) != len(want)+1 {
		t.Fatalf("sent %d notices after a failure, want %d", len(sent), len(want)+1)
	}
}

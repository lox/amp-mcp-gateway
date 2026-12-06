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
	n := &fakeNotifier{workspace: "demo-fixture-workspace"}
	g.Notifier = n
	// Outcomes from before the notifier first ran are never announced.
	if _, err := g.submit(t.Context(), input("before-start", "x")); err != nil {
		t.Fatal(err)
	}
	if err := s.Decide(t.Context(), "before-start", "owner", false); err != nil {
		t.Fatal(err)
	}
	if err := g.sendThreadNotices(t.Context()); err != nil || len(n.sent) != 0 {
		t.Fatalf("initial run sent %v, %v", n.sent, err)
	}

	runWorker(t, g)
	pending, err := g.submit(t.Context(), input("approved-op", "x"))
	submitter := withAmpIdentity(t.Context(), demoIdentity("owner"))
	other := demoIdentity("owner")
	other.ThreadID = "T-00000000-0000-0000-0000-000000000003"
	if err != nil || !g.threadNotice(submitter, pending) {
		t.Fatalf("pending operation does not promise a notice: %v", err)
	}
	if g.threadNotice(withAmpIdentity(t.Context(), other), pending) {
		t.Fatal("promised a notice to a thread that did not submit the operation")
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
	// Expiry, another owner's operation, a workspace the grant does not reach,
	// and one that never waited for approval.
	outside := store.Operation{ID: "outside-op", Status: "pending", Created: now, Expires: now + 60, AmpUserID: "owner", AmpWorkspaceID: "other-workspace", AmpThreadID: demoThreadID}
	if g.threadNotice(submitter, outside) {
		t.Fatal("promised a notice outside the grant's workspace")
	}
	for _, o := range []store.Operation{
		outside,
		{ID: "expired-op", Status: "pending", Created: now - 10, Expires: now - 1, AmpUserID: "owner", AmpWorkspaceID: "demo-fixture-workspace", AmpThreadID: demoThreadID},
		{ID: "foreign-op", Status: "pending", Created: now, Expires: now + 60, AmpUserID: "someone-else", AmpThreadID: "T-00000000-0000-0000-0000-000000000002"},
		{ID: "never-pending", Status: "ready", Created: now, Expires: now + 60, AmpUserID: "owner", AmpThreadID: demoThreadID},
	} {
		if _, err := s.Submit(t.Context(), o); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"foreign-op", "outside-op"} {
		if err := s.Decide(t.Context(), id, "owner", false); err != nil {
			t.Fatal(err)
		}
	}
	await(t, s, "expired-op", "expired")
	await(t, s, "never-pending", "denied")

	if err := g.sendThreadNotices(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"approved-op": "succeeded", "denied-op": "denied", "expired-op": "expired"}
	if len(n.sent) != len(want) {
		t.Fatalf("sent %d notices, want %d: %v", len(n.sent), len(want), n.sent)
	}
	for _, sent := range n.sent {
		if sent.thread != demoThreadID {
			t.Fatalf("notice to %s", sent.thread)
		}
		matched := false
		for id, status := range want {
			matched = matched || strings.Contains(sent.message, "`"+id+"` is now `"+status+"`")
		}
		if !matched || !strings.Contains(sent.message, "get_operation") {
			t.Fatalf("unexpected notice %q", sent.message)
		}
	}

	// A failed post is not retried, and delivered notices are not repeated.
	n.fail = errors.New("Amp API returned HTTP 503")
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
	if len(n.sent) != len(want)+1 {
		t.Fatalf("sent %d notices after a failure, want %d", len(n.sent), len(want)+1)
	}
}

type fakeNotifier struct {
	workspace string
	fail      error
	sent      []struct{ thread, message string }
}

func (n *fakeNotifier) Reaches(_ context.Context, workspace string) (bool, error) {
	return workspace == n.workspace, nil
}

func (n *fakeNotifier) Notify(_ context.Context, thread, message string) error {
	n.sent = append(n.sent, struct{ thread, message string }{thread, message})
	return n.fail
}

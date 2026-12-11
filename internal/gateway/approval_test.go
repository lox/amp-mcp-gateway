package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestExactApprovalPreservesMCPNumbers(t *testing.T) {
	g, s, b := fixture(t)
	g.cfg.Tools[0].InputSchema = map[string]any{"type": "object"}
	var err error
	g, err = New(g.cfg, s, b)
	if err != nil {
		t.Fatal(err)
	}
	g.cfg.Demo = true
	mcpHandler, _ := g.DemoHandlers("number-test")
	server := httptest.NewServer(mcpHandler)
	defer server.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "number-test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL, HTTPClient: &http.Client{Transport: bearer{"number-test"}}, MaxRetries: -1, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "call_tools", Arguments: json.RawMessage(`{"request_id":"large-number","calls":[{"tool_id":"notes.write","arguments":{"id":9007199254740993}}]}`)})
	if err != nil || result.IsError {
		t.Fatalf("call: %v %v", result, err)
	}
	o, err := s.Get(t.Context(), "large-number")
	if err != nil {
		t.Fatal(err)
	}
	if o.Arguments["id"] != json.Number("9007199254740993") {
		t.Fatalf("number changed: %v", o.Arguments["id"])
	}
}

func TestTrustApprovalForm(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values url.Values
		status int
		grant  string // breadth:scope:expiry of the saved grant, if any
	}{
		{"approve once", url.Values{"trust": {"once"}}, 303, ""},
		{"no trust field approves once", nil, 303, ""},
		{"thread trusts the connection forever", url.Values{"trust": {"thread"}, "shown-thread": {"card"}}, 303, "connection:thread:never"},
		{"project trusts the connection forever", url.Values{"trust": {"project"}, "shown-project": {"card"}}, 303, "connection:project:never"},
		{"thread trusts the tool forever", url.Values{"trust": {"thread-tool"}, "shown-thread-tool": {"card"}}, 303, "tool:thread:never"},
		{"project trusts the tool forever", url.Values{"trust": {"project-tool"}, "shown-project-tool": {"card"}}, 303, "tool:project:never"},
		{"a page that did not show what trust also approves is refused", url.Values{"trust": {"thread"}}, 400, ""},
		{"stale form selectors are refused, not widened", url.Values{"trust": {"thread"}, "shown-thread": {"card"}, "arguments": {"exact"}, "covers": {"tool"}, "expiry": {"24h"}}, 400, ""},
		{"stale fields do not block approve once", url.Values{"trust": {"once"}, "arguments": {"exact"}, "expiry": {"24h"}}, 303, ""},
		{"unknown trust", url.Values{"trust": {"connection"}}, 400, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, s, _ := fixture(t)
			g.cfg.AmpUserID = "user-owner"
			ctx := withAmpIdentity(t.Context(), ampIdentity{Subject: "amp:user-owner", UserID: "user-owner", ThreadID: "T-01a0b6d8-e50f-7723-941c-60bca63723ba", ProjectID: "project"})
			o, err := g.submit(ctx, input("trust-form", "exact text"))
			if err != nil {
				t.Fatal(err)
			}
			h, cookie := adminUI(t, g, nil)
			card := formRequest(h, cookie, "GET", "/operations/"+o.ID, nil).Body.String()
			for key, values := range tc.values {
				if values[0] == "card" {
					tc.values[key] = []string{shownOnCard(t, card, key)}
				}
			}
			w := formRequest(h, cookie, "POST", "/operations/"+o.ID+"/approve", tc.values)
			if w.Code != tc.status {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			grants, err := s.ApprovalGrants(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if len(grants) == 1 && grants[0].Connection == o.Connection && (grants[0].Breadth == "connection") == (grants[0].Tool == "") && (grants[0].Tool == "" || grants[0].Tool == o.Tool) {
				got = grants[0].Breadth + ":" + grants[0].Scope + ":" + grants[0].Expiry
			}
			if got != tc.grant || len(grants) > 1 || (tc.grant == "" && len(grants) != 0) {
				t.Fatalf("grants = %+v, want %q", grants, tc.grant)
			}
			op, err := s.Get(t.Context(), o.ID)
			if err != nil {
				t.Fatal(err)
			}
			want := "pending"
			if tc.status == 303 {
				want = "ready"
			}
			if op.Status != want {
				t.Fatalf("operation = %s, want %s", op.Status, want)
			}
		})
	}
}

func TestConnectionApprovalCatalogueBinding(t *testing.T) {
	g, s, b := fixture(t)
	g.cfg.AmpUserID = "user-owner"
	second := g.cfg.Tools[0]
	second.ID, second.Name = "notes.delete", "delete"
	g.cfg.Tools = append(g.cfg.Tools, second)
	var err error
	g, err = New(g.cfg, s, b)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withAmpIdentity(t.Context(), ampIdentity{Subject: "amp:user-owner", UserID: "user-owner", ThreadID: "T-01a0b6d8-e50f-7723-941c-60bca63723ba", ProjectID: "project"})
	first, err := g.submit(ctx, input("connection-source", "first"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveWithOptions(t.Context(), first.ID, "owner", store.ApprovalOptions{Breadth: "connection", Scope: "project", Expiry: "never"}, nil, ""); err != nil {
		t.Fatal(err)
	}
	in := input("cross-tool", "different")
	in.Calls[0].ToolID = second.ID
	queued, err := g.submit(ctx, in)
	if err != nil || queued.Status != "ready" {
		t.Fatalf("cross tool = %s: %v", queued.Status, err)
	}
	// Simulate a restart with a newly discovered tool, without relying on the
	// catalogue-save path's eager revocation of grants.
	third := second
	third.ID, third.Name = "notes.new", "new"
	g.cfg.Tools = append(g.cfg.Tools, third)
	g, err = New(g.cfg, s, b)
	if err != nil {
		t.Fatal(err)
	}
	in.RequestID, in.Calls[0].ToolID = "new-tool", third.ID
	fresh, err := g.submit(ctx, in)
	if err != nil || fresh.Status != "pending" {
		t.Fatalf("changed catalogue = %s: %v", fresh.Status, err)
	}
	runWorker(t, g)
	await(t, s, queued.ID, "denied")
	if b.calls.Load() != 0 {
		t.Fatal("old catalogue consent dispatched")
	}
}

func TestTrustApprovesCoveredPendingRequests(t *testing.T) {
	g, s, b := fixture(t)
	g.cfg.AmpUserID = "user-owner"
	thread := ampIdentity{Subject: "amp:user-owner", UserID: "user-owner", ThreadID: "T-01a0b6d8-e50f-7723-941c-60bca63723ba", ProjectID: "project"}
	ctx := withAmpIdentity(t.Context(), thread)
	// Same tool binding, but submitted before the catalogue gained a tool, so
	// its connection binding no longer matches and dispatch would deny it.
	stale, err := g.submit(ctx, input("old-catalogue", "stale"))
	if err != nil {
		t.Fatal(err)
	}
	second := g.cfg.Tools[0]
	second.ID, second.Name = "notes.delete", "delete"
	g.cfg.Tools = append(g.cfg.Tools, second)
	if g, err = New(g.cfg, s, b); err != nil {
		t.Fatal(err)
	}
	submit := func(ctx context.Context, id, tool string) store.Operation {
		in := input(id, id)
		if tool != "" {
			in.Calls[0].ToolID = tool
		}
		o, err := g.submit(ctx, in)
		if err != nil || o.Status != "pending" {
			t.Fatalf("%s = %s: %v", id, o.Status, err)
		}
		return o
	}
	trigger := submit(ctx, "trust-trigger", "")
	submit(ctx, "same-tool", "")
	submit(ctx, "other-tool", second.ID)
	other := thread
	other.ThreadID = "T-01a0b6d8-e50f-7723-941c-60bca63723bb"
	submit(withAmpIdentity(t.Context(), other), "other-thread", "")

	h, cookie := adminUI(t, g, nil)
	page := formRequest(h, cookie, "GET", "/operations/"+trigger.ID, nil).Body.String()
	// Trusting the tool covers one sibling; the connection also covers the
	// other tool. Neither covers the stale request or another thread.
	for _, want := range []string{
		`value="thread-tool">Approve &amp; trust write for this thread<span class="trust-covers">+1</span>`,
		`value="thread">Approve &amp; trust all notes tools for this thread<span class="trust-covers">+2</span>`,
		"Trusting this thread also approves 2 other pending requests it covers.",
		`value="project">Approve &amp; trust all notes tools for this project<span class="trust-covers">+3</span>`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("card missing %q", want)
		}
	}
	// Coverage the card did not show is refused untouched, back to a fresh card.
	w := formRequest(h, cookie, "POST", "/operations/"+trigger.ID+"/approve", url.Values{"trust": {"thread-tool"}, "shown-thread-tool": {"stale"}})
	if w.Code != 303 || w.Header().Get("Location") != "/operations/"+trigger.ID+"?coverage=changed" {
		t.Fatalf("stale coverage = %d %s", w.Code, w.Header().Get("Location"))
	}
	if o, _ := s.Get(t.Context(), trigger.ID); o.Status != "pending" {
		t.Fatalf("refused trust changed the trigger: %s", o.Status)
	}
	if !strings.Contains(formRequest(h, cookie, "GET", w.Header().Get("Location"), nil).Body.String(), "Nothing was approved") {
		t.Fatal("refreshed card does not explain the refusal")
	}
	if w := formRequest(h, cookie, "POST", "/operations/"+trigger.ID+"/approve", url.Values{"trust": {"thread-tool"}, "shown-thread-tool": {shownOnCard(t, page, "shown-thread-tool")}}); w.Code != 303 {
		t.Fatalf("approve = %d: %s", w.Code, w.Body.String())
	}
	for id, want := range map[string]string{"trust-trigger": "ready", "same-tool": "ready", "other-tool": "pending", "other-thread": "pending", stale.ID: "pending"} {
		if o, err := s.Get(t.Context(), id); err != nil || o.Status != want {
			t.Errorf("%s = %s, want %s: %v", id, o.Status, want, err)
		}
	}
	requests, _, err := s.Audit(t.Context(), store.AuditFilter{Query: "same-tool", Until: time.Now().Unix() + 1})
	if err != nil || len(requests) != 1 {
		t.Fatalf("audit = %+v %v", requests, err)
	}
	if got := auditEvent(requests[0], len(requests[0].Events)-1); got != "Approved by new standing thread approval" {
		t.Fatalf("audit says %q", got)
	}
}

func TestBulkDecisions(t *testing.T) {
	g, s, _ := fixture(t)
	g.cfg.AmpUserID = "user-owner"
	thread := ampIdentity{Subject: "amp:user-owner", UserID: "user-owner", ThreadID: "T-01a0b6d8-e50f-7723-941c-60bca63723ba", ProjectID: "project"}
	other := thread
	other.ThreadID = "T-01a0b6d8-e50f-7723-941c-60bca63723bb"
	for id, identity := range map[string]ampIdentity{"bulk-one": thread, "bulk-two": thread, "bulk-other": other, "bulk-decided": other} {
		if _, err := g.submit(withAmpIdentity(t.Context(), identity), input(id, id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Decide(t.Context(), "bulk-decided", "owner", false); err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g, nil)
	// Each thread's requests sit together under its own select-thread box.
	page := formRequest(h, cookie, "GET", "/approvals", nil).Body.String()
	groups := strings.Split(page, "data-select-group")
	if len(groups) != 3 {
		t.Fatalf("want two thread groups:\n%s", page)
	}
	for _, group := range groups[1:] {
		one, other := strings.Contains(group, `value="bulk-one"`), strings.Contains(group, `value="bulk-other"`)
		if one == other || one != strings.Contains(group, `value="bulk-two"`) {
			t.Fatalf("requests not grouped by thread:\n%s", page)
		}
	}
	// Forms past their size limit are refused before any decision.
	oversized := url.Values{"decision": {"deny"}, "id": {"bulk-one"}, "padding": {strings.Repeat("x", 64<<10)}}
	for _, values := range []url.Values{{"decision": {"approve"}}, {"decision": {"trust"}, "id": {"bulk-one"}}, oversized} {
		if w := formRequest(h, cookie, "POST", "/approvals/bulk", values); w.Code != 400 {
			t.Fatalf("%v = %d", values, w.Code)
		}
	}
	w := formRequest(h, cookie, "POST", "/approvals/bulk", url.Values{"decision": {"approve"}, "id": {"bulk-one", "bulk-two", "bulk-decided", "bulk-one"}})
	if w.Code != 303 || w.Header().Get("Location") != "/approvals?decided=approved&count=2&skipped=1" {
		t.Fatalf("bulk approve = %d %s", w.Code, w.Header().Get("Location"))
	}
	for id, want := range map[string]string{"bulk-one": "ready", "bulk-two": "ready", "bulk-other": "pending", "bulk-decided": "denied"} {
		if o, err := s.Get(t.Context(), id); err != nil || o.Status != want {
			t.Errorf("%s = %s, want %s: %v", id, o.Status, want, err)
		}
	}
	if events, err := s.OperationEvents(t.Context(), "bulk-one"); err != nil || len(events) != 2 || events[0].Kind != "ready" || events[0].Actor == "" {
		t.Fatalf("bulk approval not audited: %+v %v", events, err)
	}
	if body := formRequest(h, cookie, "GET", "/approvals?decided=approved&count=2&skipped=1", nil).Body.String(); !strings.Contains(body, "Approved 2 requests. 1 skipped: already decided or expired.") {
		t.Fatal("bulk result not shown")
	}
	w = formRequest(h, cookie, "POST", "/approvals/bulk", url.Values{"decision": {"deny"}, "id": {"bulk-other"}})
	if w.Code != 303 || w.Header().Get("Location") != "/approvals?decided=denied&count=1&skipped=0" {
		t.Fatalf("bulk deny = %d %s", w.Code, w.Header().Get("Location"))
	}
	if o, _ := s.Get(t.Context(), "bulk-other"); o.Status != "denied" {
		t.Fatalf("bulk-other = %s", o.Status)
	}
	// A single decision tells a decided request from an approval it cannot
	// take: project trust for a request with no verified project.
	noProject := thread
	noProject.ProjectID = ""
	if _, err := g.submit(withAmpIdentity(t.Context(), noProject), input("single-request", "single-request")); err != nil {
		t.Fatal(err)
	}
	if w := formRequest(h, cookie, "POST", "/operations/bulk-decided/approve", nil); w.Code != http.StatusConflict {
		t.Fatalf("decided request = %d", w.Code)
	}
	if w := formRequest(h, cookie, "POST", "/operations/single-request/approve", url.Values{"trust": {"project"}, "shown-project": {"none"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid trust = %d %s", w.Code, w.Body.String())
	}
	if o, _ := s.Get(t.Context(), "single-request"); o.Status != "pending" {
		t.Fatalf("invalid trust changed the request: %s", o.Status)
	}
	if w := formRequest(h, cookie, "POST", "/approval-grants/missing/revoke", nil); w.Code != http.StatusConflict {
		t.Fatalf("missing grant = %d", w.Code)
	}
	// A storage failure is reported, not counted as already decided.
	s.Close()
	if w := formRequest(h, cookie, "POST", "/approvals/bulk", url.Values{"decision": {"deny"}, "id": {"bulk-one"}}); w.Code != 503 || !strings.Contains(w.Body.String(), "Recorded 0 decisions") {
		t.Fatalf("storage failure = %d %s", w.Code, w.Body.String())
	}
	for _, path := range []string{"/operations/single-request/deny", "/approval-grants/missing/revoke"} {
		if w := formRequest(h, cookie, "POST", path, nil); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s with storage failure = %d", path, w.Code)
		}
	}
}

// shownOnCard returns the coverage digest a rendered card submits for name.
func shownOnCard(t *testing.T, card, name string) string {
	t.Helper()
	m := regexp.MustCompile(`name="` + name + `" value="([0-9a-f]+)"`).FindStringSubmatch(card)
	if m == nil {
		t.Fatalf("card has no %s", name)
	}
	return m[1]
}

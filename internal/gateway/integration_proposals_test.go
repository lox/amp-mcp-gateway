package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func integrationFixture(t *testing.T) (*Gateway, http.Handler, *http.Cookie, *mcp.ClientSession, integrationInput) {
	t.Helper()
	g, s, _ := fixture(t)
	g.cfg.Integrations = []Integration{{ID: "api-key", Provider: secretProvider, Account: "Example API key", Credential: "fake-proposal-credential", Policy: "require_approval"}}
	m, err := upstream.New(g.cfg.BaseURL, g.cfg.UpstreamConnections(), s)
	if err != nil {
		t.Fatal(err)
	}
	g.backend = m
	h, cookie := adminUI(t, g, m)
	mcpHandler, _ := g.DemoHandlers("proposal-test-token")
	server := httptest.NewServer(mcpHandler)
	t.Cleanup(server.Close)
	client := mcp.NewClient(&mcp.Implementation{Name: "proposal-client", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL, HTTPClient: &http.Client{Transport: bearer{"proposal-test-token"}}, MaxRetries: -1, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	var in integrationInput
	if err := json.Unmarshal([]byte(`{"bundle":{"ID":"custom","Origin":"https://api.example.com","Auth":{"Form":"ApiKey"},"Source":"throw new Error('review must not execute code')","Tools":[{"Name":"list","Handler":"list","Description":"List items","InputSchema":{"type":"object"},"OutputSchema":{"type":"object"},"HTTP":[{"Method":"POST","Path":"/rpc","Params":{"Command":"list"}}]}]},"secret_ref":"Example API key"}`), &in); err != nil {
		t.Fatal(err)
	}
	return g, h, cookie, session, in
}

func proposeIntegrationPath(t *testing.T, session *mcp.ClientSession, in any) string {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "propose_integration", Arguments: in})
	if err != nil || result.IsError {
		t.Fatalf("propose: %v %v", result, err)
	}
	raw, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var out policyResult
	if err := json.Unmarshal(raw, &out); err != nil || out.ReviewURL == "" || out.Expires.Before(time.Now().Add(23*time.Hour)) {
		t.Fatalf("proposal result: %s %v", raw, err)
	}
	u, err := url.Parse(out.ReviewURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Path
}

func TestIntegrationProposalNumericSchemas(t *testing.T) {
	for _, bound := range []struct{ keyword, number string }{
		{"minimum", "1"},
		{"minimum", "1.0"},
		{"minimum", "1e0"},
		{"minimum", "1.5"},
		{"maximum", "9007199254740993"},
	} {
		for _, restart := range []bool{false, true} {
			state := "installed"
			if restart {
				state = "reloaded"
			}
			t.Run(bound.number+"/"+state, func(t *testing.T) {
				g, h, cookie, session, in := integrationFixture(t)
				in.Bundle.Source = `export function list(args) { return {page: args.page}; }`
				tool := &in.Bundle.Tools[0]
				tool.HTTP = nil
				tool.InputSchema = map[string]any{"type": "object", "properties": map[string]any{
					"page": map[string]any{"type": "integer", bound.keyword: json.Number(bound.number)},
				}, "required": []any{"page"}}
				tool.OutputSchema = tool.InputSchema
				path := proposeIntegrationPath(t, session, in)
				if w := formRequest(h, cookie, "POST", path+"/install", nil); w.Code != 303 {
					t.Fatalf("install: %d %s", w.Code, w.Body.String())
				}
				w := formRequest(h, cookie, "POST", "/connections/custom/discover", url.Values{"skip_jev": {"true"}})
				match := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
				if w.Code != 200 || len(match) != 2 {
					t.Fatalf("discover: %d %s", w.Code, w.Body.String())
				}
				w = formRequest(h, cookie, "POST", "/connections/custom/tools", url.Values{"ticket": {match[1]}, "default_policy": {"allow"}, "policy_0": {"allow"}})
				if w.Code != 303 {
					t.Fatalf("review: %d %s", w.Code, w.Body.String())
				}
				if restart {
					cfg := g.cfg
					cfg.Connections = nil // Managed installations come from the saved catalogue, not startup files.
					if err := LoadCatalogue(t.Context(), &cfg, g.store); err != nil {
						t.Fatal(err)
					}
					manager, err := upstream.New(cfg.BaseURL, cfg.UpstreamConnections(), g.store)
					if err != nil {
						t.Fatal(err)
					}
					g, err = New(cfg, g.store, manager)
					if err != nil {
						t.Fatal(err)
					}
					handler, _ := g.DemoHandlers("proposal-test-token")
					server := httptest.NewServer(handler)
					t.Cleanup(server.Close)
					client := mcp.NewClient(&mcp.Implementation{Name: "reloaded-proposal-client", Version: "1"}, nil)
					session, err = client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL, HTTPClient: &http.Client{Transport: bearer{"proposal-test-token"}}, MaxRetries: -1, DisableStandaloneSSE: true}, nil)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { session.Close() })
				}
				runWorker(t, g)
				result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "call_tools", Arguments: map[string]any{
					"request_id": "numeric-schema-call", "calls": []any{map[string]any{"tool_id": "custom.list", "arguments": map[string]any{"page": 2}}},
				}})
				if err != nil || result.IsError {
					t.Fatalf("call: %v %v", result, err)
				}
				// The first invocation compiles Wasm, which is slower under the race detector.
				deadline := time.Now().Add(30 * time.Second)
				operation, err := g.store.Get(t.Context(), "numeric-schema-call")
				for err == nil && (operation.Status == "ready" || operation.Status == "running") && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
					operation, err = g.store.Get(t.Context(), "numeric-schema-call")
				}
				if err != nil || operation.Status != "succeeded" {
					t.Fatalf("execution: status=%s result=%s err=%v", operation.Status, operation.Result, err)
				}
				var output struct{ Content []struct{ Text string } }
				if err := json.Unmarshal(operation.Result, &output); err != nil || len(output.Content) != 1 {
					t.Fatalf("result: %s %v", operation.Result, err)
				}
				var value struct{ Page int }
				if err := json.Unmarshal([]byte(output.Content[0].Text), &value); err != nil || value.Page != 2 {
					t.Fatalf("handler result: %s %v", output.Content[0].Text, err)
				}
			})
		}
	}
}

func TestIntegrationProposalInstallAndReplace(t *testing.T) {
	g, h, cookie, session, in := integrationFixture(t)
	before := digest(g.catalogue())
	path := proposeIntegrationPath(t, session, in)
	if digest(g.catalogue()) != before {
		t.Fatal("proposal changed configuration")
	}
	// Caller mutations must not alter the stored candidate's nested grants or auth.
	// Exercise the ownership boundary directly as well as the public MCP path.
	independent := integrationInput{Bundle: in.Bundle, SecretRef: "api-key"}
	out, err := g.proposeIntegration(t.Context(), independent)
	if err != nil {
		t.Fatal(err)
	}
	independent.Bundle.Auth.Form = "ChangedKey"
	independent.Bundle.Tools[0].HTTP[0].Params["Command"] = "delete"
	u, _ := url.Parse(out.ReviewURL)
	path = u.Path
	w := formRequest(h, cookie, "GET", path, nil)
	for _, want := range []string{"Install custom", "Example API key", "api-key", "ApiKey", "https://api.example.com", "&#34;Command&#34;: &#34;list&#34;", "review must not execute code"} {
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("review missing %q: %d %s", want, w.Code, w.Body.String())
		}
	}
	if strings.Contains(w.Body.String(), "fake-proposal-credential") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("review leaked credential or allowed caching")
	}
	w = formRequest(h, cookie, "POST", path+"/install", url.Values{"secret_ref": {"other"}, "Source": {"replaced"}, "default_policy": {"allow"}})
	if w.Code != 303 || w.Header().Get("Location") != "/connections/custom/tools" {
		t.Fatalf("install: %d %s", w.Code, w.Body.String())
	}
	var restored Config
	if err := LoadCatalogue(t.Context(), &restored, g.store); err != nil {
		t.Fatal(err)
	}
	c := restored.Connections[len(restored.Connections)-1]
	if c.SecretRef != "api-key" || c.BearerToken != "" || c.JavaScript.Auth.Form != "ApiKey" || c.JavaScript.Tools[0].HTTP[0].Params["Command"] != "list" {
		t.Fatalf("installation did not preserve immutable reference/manifest: %+v", c)
	}
	if _, exists := g.tools["custom.list"]; exists {
		t.Fatal("installation activated unreviewed tool")
	}
	if w := formRequest(h, cookie, "POST", path+"/install", nil); w.Code != 409 {
		t.Fatal("proposal replay accepted")
	}
	// Complete the existing tool review, then confirm replacement pauses it again.
	w = formRequest(h, cookie, "POST", "/connections/custom/discover", url.Values{"skip_jev": {"true"}})
	match := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if w.Code != 200 || len(match) != 2 {
		t.Fatalf("discover: %d %s", w.Code, w.Body.String())
	}
	w = formRequest(h, cookie, "POST", "/connections/custom/tools", url.Values{"ticket": {match[1]}, "default_policy": {"allow"}, "policy_0": {"allow"}})
	if w.Code != 303 {
		t.Fatalf("tool review: %d %s", w.Code, w.Body.String())
	}
	find := func() string {
		t.Helper()
		r, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "find_tools", Arguments: map[string]any{"query": "custom"}})
		if err != nil || r.IsError {
			t.Fatalf("find: %v %v", r, err)
		}
		raw, _ := json.Marshal(r.StructuredContent)
		return string(raw)
	}
	if !strings.Contains(find(), "custom.list") {
		t.Fatal("reviewed tool unavailable")
	}
	in.Bundle = javascriptUpload{ID: c.ID, Origin: c.JavaScript.Origin, Auth: c.JavaScript.Auth, Source: c.JavaScript.Source, Tools: c.JavaScript.Tools}
	path = proposeIntegrationPath(t, session, in)
	if w := formRequest(h, cookie, "GET", path, nil); !strings.Contains(w.Body.String(), "Replace integration") {
		t.Fatal("existing ID not shown as replacement")
	}
	if w := formRequest(h, cookie, "POST", path+"/install", nil); w.Code != 303 || strings.Contains(find(), "custom.list") {
		t.Fatal("replacement failed or old review still active", w.Code)
	}
	events, err := g.store.Events(t.Context())
	if err != nil || events[0].Kind != "integration-installed" || !strings.Contains(events[0].Actor, "proposal ") {
		t.Fatal("missing human audit", events, err)
	}
}

func TestIntegrationProposalBoundaries(t *testing.T) {
	for _, scenario := range []string{"unauthenticated", "csrf", "expired", "stale", "changed-and-restored", "discard", "get-install", "other-owner", "bearer-only", "private-secret", "private-replacement", "denied-secret", "unknown-secret", "ambiguous-name", "collision", "unknown-field"} {
		t.Run(scenario, func(t *testing.T) {
			g, h, cookie, session, in := integrationFixture(t)
			switch scenario {
			case "other-owner", "bearer-only", "private-secret", "private-replacement":
				g.cfg.Demo = false
				identity := ampIdentity{UserID: g.cfg.AmpUserID, ThreadID: demoThreadID}
				if scenario == "other-owner" {
					identity.UserID = "other"
				}
				if scenario == "bearer-only" {
					identity = ampIdentity{}
				}
				if scenario == "private-secret" {
					g.cfg.PrivateConnections = map[string]bool{"api-key": true}
				}
				if scenario == "private-replacement" {
					g.cfg.Connections = append(g.cfg.Connections, upstream.Connection{ID: "custom", ManagedJavaScript: true})
					g.cfg.PrivateConnections = map[string]bool{"custom": true}
				}
				if _, err := g.proposeIntegration(withAmpIdentity(t.Context(), identity), in); err == nil {
					t.Fatal("unauthorized proposal accepted")
				}
				if scenario == "private-secret" {
					if _, err := g.proposeIntegration(withAmpIdentity(t.Context(), demoIdentity(g.cfg.AmpUserID)), in); err != nil {
						t.Fatal("verified private owner could not propose binding", err)
					}
				}
				return
			case "denied-secret":
				g.cfg.Integrations[0].Policy = "deny"
			case "unknown-secret":
				in.SecretRef = "missing"
			case "ambiguous-name":
				g.cfg.Integrations = append(g.cfg.Integrations, Integration{ID: "other-key", Provider: secretProvider, Account: "Example API key", Credential: "other", Policy: "allow"})
			case "collision":
				in.Bundle.ID = "notes"
			case "unknown-field":
				raw, _ := json.Marshal(in)
				raw = []byte(strings.Replace(string(raw), `"Origin":`, `"SourceFile":"/etc/passwd","Origin":`, 1))
				r, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "propose_integration", Arguments: json.RawMessage(raw)})
				if err != nil || !r.IsError {
					t.Fatal("unknown authority field accepted", r, err)
				}
				return
			}
			if scenario == "denied-secret" || scenario == "unknown-secret" || scenario == "ambiguous-name" || scenario == "collision" {
				if _, err := g.proposeIntegration(t.Context(), in); err == nil {
					t.Fatal("invalid proposal accepted")
				}
				return
			}
			path := proposeIntegrationPath(t, session, in)
			before := digest(g.catalogue())
			method, decision, want := "POST", "/install", 409
			switch scenario {
			case "unauthenticated":
				cookie, want = nil, 303
			case "csrf":
				want = 403
			case "expired":
				for key, p := range g.integrationProposals {
					p.Expires = time.Now().Add(-time.Second)
					g.integrationProposals[key] = p
				}
			case "stale":
				g.cfg.Connections[0].Account = "changed"
			case "changed-and-restored":
				for _, name := range []string{"Renamed", "Example API key"} {
					w := formRequest(h, cookie, "POST", "/secrets", url.Values{"id": {"api-key"}, "name": {name}, "policy": {"require_approval"}})
					if w.Code != 303 {
						t.Fatalf("save secret: %d %s", w.Code, w.Body.String())
					}
				}
			case "discard":
				decision, want = "/discard", 303
			case "get-install":
				method, want = "GET", 405
			}
			if scenario == "expired" || scenario == "stale" || scenario == "changed-and-restored" {
				w := formRequest(h, cookie, "GET", "/integrations/javascript", nil)
				if w.Code != 200 || strings.Contains(w.Body.String(), path) {
					t.Fatal("management listed a proposal that can no longer be installed")
				}
			}
			var w *httptest.ResponseRecorder
			if scenario == "csrf" {
				r := httptest.NewRequest("POST", path+decision, nil)
				r.AddCookie(cookie)
				r.Header.Set("Origin", "https://attacker.example")
				w = httptest.NewRecorder()
				h.ServeHTTP(w, r)
			} else {
				w = formRequest(h, cookie, method, path+decision, nil)
			}
			if w.Code != want {
				t.Fatalf("got %d want %d: %s", w.Code, want, w.Body.String())
			}
			if scenario != "stale" && digest(g.catalogue()) != before {
				t.Fatal("authority changed")
			}
			if scenario == "discard" {
				if w := formRequest(h, cookie, "POST", path+"/install", nil); w.Code != 409 {
					t.Fatal("discarded proposal replayed")
				}
			}
		})
	}
}

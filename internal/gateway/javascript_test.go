package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"ampcode.com/lox/amp-mcp-gateway/internal/jsintegration"
	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"ampcode.com/lox/amp-mcp-gateway/internal/upstream"
)

func javascriptUploadRequest(t *testing.T, h http.Handler, cookie *http.Cookie, path, bundle, token, revision string, fields ...map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("bundle", "bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte(bundle)); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{"token": token, "revision": revision} {
		if err := writer.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	for _, extra := range fields {
		for key, value := range extra {
			if err := writer.WriteField(key, value); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", path, &body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestJavaScriptManagement(t *testing.T) {
	g, h, cookie, session, in := integrationFixture(t)
	check := func(path string, wants ...string) string {
		t.Helper()
		w := formRequest(h, cookie, "GET", path, nil)
		body := w.Body.String()
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, "fake-proposal-credential") {
			t.Fatalf("management page: %s %d %s", path, w.Code, body)
		}
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Fatalf("%s missing %q: %s", path, want, body)
			}
		}
		if strings.Contains(body, `type="file"`) {
			t.Fatal("management opened the upload form")
		}
		return body
	}
	check("/integrations/javascript", "No JavaScript integrations installed yet", "Build with Amp", "Upload bundle manually")
	path := proposeIntegrationPath(t, session, in)
	check("/integrations/javascript", "Awaiting review", path, "Example API key", "api-key", "after 24 hours")
	if w := formRequest(h, cookie, "POST", path+"/install", nil); w.Code != 303 {
		t.Fatalf("install: %d %s", w.Code, w.Body.String())
	}
	if body := check("/integrations/javascript", "Needs review", "/integrations/javascript/custom"); strings.Contains(body, path) {
		t.Fatal("installed proposal remains in the pending list")
	}
	check("/integrations/javascript/custom", "Configure custom", "Needs review", "Example API key", "ApiKey", "Source &amp; HTTP capabilities", "review must not execute code", "/connections/custom/tools", "/audit?connection=custom", "Upload a replacement bundle manually")
	w := formRequest(h, cookie, "POST", "/connections/custom/discover", url.Values{"skip_jev": {"true"}})
	match := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if w.Code != 200 || len(match) != 2 {
		t.Fatalf("discover: %d %s", w.Code, w.Body.String())
	}
	for _, step := range []struct {
		path, status string
		values       url.Values
	}{
		{"/connections/custom/tools", "Active", url.Values{"ticket": {match[1]}, "default_policy": {"allow"}, "policy_0": {"allow"}}},
		{"/connections/custom/disable", "Disabled", nil},
		{"/connections/custom/enable", "Active", nil},
		{"/secrets", "Secret unavailable", url.Values{"id": {"api-key"}, "name": {"Example API key"}, "policy": {"deny"}}},
	} {
		if w := formRequest(h, cookie, "POST", step.path, step.values); w.Code != 303 {
			t.Fatalf("%s: %d %s", step.path, w.Code, w.Body.String())
		}
		check("/integrations/javascript", step.status)
		check("/integrations/javascript/custom", step.status)
	}
	for _, path := range []string{"/integrations/javascript/missing", "/integrations/javascript/notes"} {
		if w := formRequest(h, cookie, "GET", path, nil); w.Code != 404 {
			t.Fatalf("non-JavaScript management returned %d", w.Code)
		}
	}
	if w := formRequest(h, nil, "GET", "/integrations/javascript", nil); w.Code != 303 {
		t.Fatal("unauthenticated management access accepted")
	}
	other, s, _ := fixture(t)
	m, err := upstream.New(other.cfg.BaseURL, other.cfg.Connections, s)
	if err != nil {
		t.Fatal(err)
	}
	otherUI, otherCookie := adminUI(t, other, m)
	if w := formRequest(otherUI, otherCookie, "GET", "/integrations/javascript/custom", nil); w.Code != 404 {
		t.Fatal("installation crossed account boundary")
	}
	// Operator installations are visible but never offer browser replacement.
	for i := range g.cfg.Connections {
		if g.cfg.Connections[i].ID == "custom" {
			g.cfg.Connections[i].ManagedJavaScript = false
		}
	}
	check("/integrations/javascript", "Operator-managed")
	if body := check("/integrations/javascript/custom", "installed by the operator"); strings.Contains(body, "?replace=1") {
		t.Fatal("operator installation offered browser replacement")
	}
}

func TestJavaScriptUploadReviewAndReplacement(t *testing.T) {
	t.Setenv("TYPESAFE_API_KEY", "")
	g, s, _ := fixture(t)
	m, err := upstream.New(g.cfg.BaseURL, g.cfg.Connections, s)
	if err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g, m)
	bundle := `{"ID":"custom","Origin":"https://api.example.com","Auth":{"Form":"ApiKey"},"Source":"throw new Error('upload must not evaluate source')","Tools":[{"Name":"read","Handler":"read","InputSchema":{"type":"object"},"OutputSchema":{"type":"object"},"HTTP":[{"Method":"POST","Path":"/items","Params":{"Command":"list"}}]}]}`
	upload := func(raw, token, revision string) *httptest.ResponseRecorder {
		t.Helper()
		path := "/integrations/javascript"
		if revision != "" {
			path = "/integrations/javascript/custom"
		}
		return javascriptUploadRequest(t, h, cookie, path, raw, token, revision)
	}
	if w := javascriptUploadRequest(t, h, nil, "/integrations/javascript", bundle, "fake-upload-token", ""); w.Code != 303 || w.Header().Get("Location") == "/connections/custom/tools" {
		t.Fatalf("unauthenticated upload accepted: %d", w.Code)
	}
	if w := upload(bundle, "fake-upload-token", ""); w.Code != 303 {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	if _, ok := g.tools["custom.read"]; ok {
		t.Fatal("unreviewed upload exposed a tool")
	}
	for _, path := range []string{"/integrations/javascript", "/connections"} {
		w := formRequest(h, cookie, "GET", path, nil)
		want := `/connections/custom/tools`
		if path == "/integrations/javascript" {
			want = `/integrations/javascript/custom`
		}
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) || strings.Contains(w.Body.String(), "fake-upload-token") {
			t.Fatalf("uploaded adapter missing or secret leaked on %s: %d", path, w.Code)
		}
		if path == "/connections" && strings.Contains(w.Body.String(), `href="/integrations/javascript"`) {
			t.Fatal("JavaScript setup still offered under Connections")
		}
	}
	w := formRequest(h, cookie, "GET", "/integrations", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `Manage integrations`) || strings.Contains(w.Body.String(), `/integrations/javascript/custom`) {
		t.Fatal("integration card must link to management, not list individual adapters")
	}
	for _, path := range []string{"/integrations/javascript", "/integrations/javascript/custom", "/integrations/javascript?new=1", "/integrations/javascript/custom?replace=1"} {
		w := formRequest(h, cookie, "GET", path, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `<title>Amp MCP Gateway · Integrations</title>`) || !strings.Contains(w.Body.String(), `href="/integrations" aria-current="page"`) || strings.Contains(w.Body.String(), `href="/connections" aria-current="page"`) {
			t.Fatalf("wrong setup navigation on %s: %d", path, w.Code)
		}
	}
	review := func(policy string) {
		t.Helper()
		w := formRequest(h, cookie, "POST", "/connections/custom/discover", url.Values{"skip_jev": {"1"}})
		match := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if w.Code != 200 || len(match) != 2 {
			t.Fatalf("review: %d %s", w.Code, w.Body.String())
		}
		if got := g.drafts[match[1]].Tools[0].Policy; got != "require_approval" {
			t.Fatalf("new/replaced tool inherited permissive default: %q", got)
		}
		w = formRequest(h, cookie, "POST", "/connections/custom/tools", url.Values{"ticket": {match[1]}, "default_policy": {"allow"}, "policy_0": {policy}})
		if w.Code != 303 {
			t.Fatalf("save: %d %s", w.Code, w.Body.String())
		}
	}
	review("allow")
	first := g.javascriptArtifact("custom")
	for _, path := range []string{"/connections/custom/tools", "/connections/custom/settings", "/integrations/javascript/custom"} {
		w := formRequest(h, cookie, "GET", path, nil)
		if w.Code != 200 || strings.Contains(w.Body.String(), "fake-upload-token") {
			t.Fatalf("token leaked or missing page: %s %d", path, w.Code)
		}
		if path == "/connections/custom/tools" && (!strings.Contains(w.Body.String(), "ApiKey") || !strings.Contains(w.Body.String(), "Command")) {
			t.Fatalf("review page omitted Auth or Params capabilities: %s", w.Body.String())
		}
	}
	var call callInput
	if err := json.Unmarshal([]byte(`{"request_id":"custom-before-replace","calls":[{"tool_id":"custom.read","arguments":{}}]}`), &call); err != nil {
		t.Fatal(err)
	}
	if o, err := g.submit(t.Context(), call); err != nil || o.Status != "ready" {
		t.Fatalf("reviewed tool not callable: %v %v", o, err)
	}
	// A byte-for-byte replacement must pause old authority, not restore it.
	if w := upload(bundle, "", first); w.Code != 303 {
		t.Fatalf("replace: %d %s", w.Code, w.Body.String())
	}
	if o, err := s.Get(t.Context(), "custom-before-replace"); err != nil || o.Status != "denied" {
		t.Fatalf("replacement retained queued authority: %v %v", o, err)
	}
	if _, err := g.submit(t.Context(), call); err == nil {
		t.Fatal("replaced tool accepted another call")
	}
	second := g.javascriptArtifact("custom")
	if first == second {
		t.Fatal("replacement reused consent identity")
	}
	if _, ok := g.tools["custom.read"]; ok {
		t.Fatal("old tool still callable after replacement")
	}
	if w := upload(bundle, "", first); w.Code != 409 {
		t.Fatalf("stale replacement accepted: %d", w.Code)
	}
	review("require_approval")
	// Rotation is a replacement too, even when source is unchanged.
	if w := upload(bundle, "rotated-fake-token", second); w.Code != 303 {
		t.Fatalf("rotate: %d %s", w.Code, w.Body.String())
	}
	if _, ok := g.tools["custom.read"]; ok {
		t.Fatal("credential rotation retained consent")
	}
	cfg := g.cfg
	cfg.Connections = nil
	if err := LoadCatalogue(t.Context(), &cfg, s); err != nil {
		t.Fatal(err)
	}
	var restored *upstream.Connection
	for i := range cfg.Connections {
		if cfg.Connections[i].ID == "custom" {
			restored = &cfg.Connections[i]
		}
	}
	if restored == nil || restored.BearerToken != "rotated-fake-token" || restored.JavaScript.Source != "throw new Error('upload must not evaluate source')" || restored.JavaScriptBinding() != g.javascriptArtifact("custom") {
		t.Fatal("uploaded source, token or generation lost across reload")
	}
	other, _, _ := fixture(t)
	if other.connectionView("custom") != nil {
		t.Fatal("bundle crossed owner stores")
	}
	if w := formRequest(h, cookie, "GET", "/connections/custom/settings", nil); !strings.Contains(w.Body.String(), `action="/connections/custom/remove"`) {
		t.Fatal("uploaded bundle has no removal control")
	}
	if w := formRequest(h, cookie, "POST", "/connections/custom/remove", url.Values{"confirm": {"remove"}}); w.Code != 303 {
		t.Fatalf("remove uploaded bundle: %d %s", w.Code, w.Body.String())
	}
	cfg.Connections = nil
	if err := LoadCatalogue(t.Context(), &cfg, s); err != nil {
		t.Fatal(err)
	}
	for _, c := range cfg.Connections {
		if c.ID == "custom" {
			t.Fatal("removed upload resurrected after restart")
		}
	}
}

func TestJavaScriptReplacementValidatesRetainedCredential(t *testing.T) {
	g, s, _ := fixture(t)
	m, err := upstream.New(g.cfg.BaseURL, g.cfg.Connections, s)
	if err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g, m)
	bundle := `{"ID":"custom","Origin":"https://api.example.com","Auth":{"Form":"ApiKey"},"Source":"export function read(){return {}}","Tools":[{"Name":"read","Handler":"read","InputSchema":{"type":"object"},"OutputSchema":{"type":"object"}}]}`
	if w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript", bundle, "form\x00credential", ""); w.Code != 303 {
		t.Fatalf("form credential upload: %d", w.Code)
	}
	first := g.javascriptArtifact("custom")
	for _, auth := range []string{"", `"Auth":{"Header":"X-Api-Key"},`} {
		replacement := strings.Replace(bundle, `"Auth":{"Form":"ApiKey"},`, auth, 1)
		w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript/custom", replacement, "", first)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "Enter a valid API credential") || strings.Contains(w.Body.String(), "form\x00credential") {
			t.Fatalf("invalid retained credential not safely rejected: %d", w.Code)
		}
		if g.javascriptArtifact("custom") != first {
			t.Fatal("rejected replacement changed the working adapter")
		}
	}
	if w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript/custom", bundle, "", first); w.Code != 303 {
		t.Fatalf("valid form credential retention rejected: %d", w.Code)
	}
	replacement := strings.Replace(bundle, `"Auth":{"Form":"ApiKey"},`, "", 1)
	if w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript/custom", replacement, "valid-header-key", g.javascriptArtifact("custom")); w.Code != 303 {
		t.Fatalf("explicit compatible replacement credential rejected: %d", w.Code)
	}
}

func TestJavaScriptUploadRejectsAuthorityAndHostPaths(t *testing.T) {
	g, s, _ := fixture(t)
	m, err := upstream.New(g.cfg.BaseURL, g.cfg.Connections, s)
	if err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g, m)
	valid := `{"ID":"custom","Origin":"https://api.example.com","Source":"export function read(){return {}}","Tools":[{"Name":"read","Handler":"read","InputSchema":{"type":"object"},"OutputSchema":{"type":"object"},"HTTP":[{"Method":"GET","Path":"/items"}]}]}`
	for _, raw := range []string{
		strings.Replace(valid, `"ID":"custom"`, `"ID":"custom","SourceFile":"/etc/passwd"`, 1),
		strings.Replace(valid, `"ID":"custom"`, `"ID":"custom","Generation":"chosen"`, 1),
		strings.Replace(valid, `"ID":"custom"`, `"ID":"custom","BearerToken":"embedded"`, 1),
		strings.Replace(valid, `"ID":"custom"`, `"ID":"custom","SecretRef":"chosen-by-bundle"`, 1),
		strings.Replace(valid, `"Handler":"read"`, `"Handler":"read","Policy":"allow"`, 1),
		strings.Replace(valid, `"GET"`, `"CONNECT"`, 1),
		strings.Replace(valid, `/items`, `/../private`, 1),
		strings.Replace(valid, `"ID":"custom"`, `"ID":"custom","Auth":{"Header":"X-Api-Key","Form":"ApiKey"}`, 1),
		strings.Replace(valid, `"ID":"custom"`, `"ID":"custom","Auth":{"Header":"Host"}`, 1),
		strings.Replace(valid, `"ID":"custom"`, `"ID":"custom","Auth":{"Form":"ApiKey"}`, 1),
		`{"ID":"custom","Origin":"https://api.example.com","Auth":{"Form":"ApiKey"},"Source":"export function read(){return {}}","Tools":[{"Name":"read","Handler":"read","InputSchema":{"type":"object"},"OutputSchema":{"type":"object"},"HTTP":[{"Method":"POST","Path":"/items","Params":{"apikey":"override"}}]}]}`,
		strings.Replace(valid, `https://api.example.com`, `https://127.0.0.1`, 1),
		valid + `{}`,
		strings.Repeat("x", (1<<20)+1),
	} {
		w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript", raw, "secret-never-echo", "")
		if w.Code != 400 || strings.Contains(w.Body.String(), "secret-never-echo") {
			t.Fatalf("invalid upload: %d", w.Code)
		}
	}
	if g.connectionView("custom") != nil {
		t.Fatal("invalid upload persisted")
	}
	// Uploads cannot replace a remote connection by reusing its ID.
	raw := strings.Replace(valid, `"custom"`, `"notes"`, 1)
	if w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript", raw, "fake", ""); w.Code != 400 {
		t.Fatalf("duplicate upload: %d", w.Code)
	}
}

func TestJavaScriptSecretReferenceLifecycle(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		steps     []url.Values // nil removes the secret; other steps save it.
		available bool
	}{
		{"rotate", []url.Values{{"value": {"rotated-api-key"}}}, true},
		{"rotate and revert", []url.Values{{"value": {"rotated-api-key"}}, {"value": {"original-api-key"}}}, true},
		{"deny", []url.Values{{"policy": {"deny"}}}, false},
		{"deny and restore", []url.Values{{"policy": {"deny"}}, {"policy": {"require_approval"}}}, true},
		{"remove", []url.Values{nil}, false},
		{"remove and recreate", []url.Values{nil, {"value": {"original-api-key"}}}, true},
		{"unsuitable credential", []url.Values{{"value": {"line\nbreak"}}}, false},
		{"invalid header credential", []url.Values{{"value": {"control\x00character"}}}, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Setenv("TYPESAFE_API_KEY", "")
			g, s, _ := fixture(t)
			m, err := upstream.New(g.cfg.BaseURL, g.cfg.UpstreamConnections(), s)
			if err != nil {
				t.Fatal(err)
			}
			h, cookie := adminUI(t, g, m)
			save := func(changes url.Values) {
				t.Helper()
				values := url.Values{"id": {"api_key"}, "name": {"API credential"}, "policy": {"require_approval"}}
				for k, v := range changes {
					values[k] = v
				}
				if w := formRequest(h, cookie, "POST", "/secrets", values); w.Code != 303 {
					t.Fatalf("save secret: %d", w.Code)
				}
			}
			save(url.Values{"value": {"original-api-key"}})
			bundle := `{"ID":"custom","Origin":"https://api.example.com","Source":"export function read(){return {}}","Tools":[{"Name":"read","Handler":"read","InputSchema":{"type":"object"},"OutputSchema":{"type":"object"},"HTTP":[{"Method":"GET","Path":"/items"}]}]}`
			for _, invalid := range []struct{ ref, token string }{{"missing", ""}, {"notes", ""}, {"api_key", "ambiguous-token"}} {
				w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript", bundle, invalid.token, "", map[string]string{"secret_ref": invalid.ref})
				if w.Code != 400 || strings.Contains(w.Body.String(), "original-api-key") {
					t.Fatal("invalid or ambiguous secret binding accepted, or value leaked")
				}
			}
			if w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript", bundle, "", "", map[string]string{"secret_ref": "api_key"}); w.Code != 303 {
				t.Fatalf("bind secret: %d %s", w.Code, w.Body.String())
			}
			if raw, err := s.LoadCatalogue(t.Context()); err != nil || bytes.Contains(raw, []byte("original-api-key")) {
				t.Fatal("referenced secret copied into persisted catalogue", err)
			}
			for _, path := range []string{"/integrations/javascript/custom", "/connections/custom/tools", "/connections/custom/settings"} {
				w := formRequest(h, cookie, "GET", path, nil)
				if w.Code != 200 || !strings.Contains(w.Body.String(), "api_key") || strings.Contains(w.Body.String(), "original-api-key") {
					t.Fatalf("missing reference or exposed value on %s", path)
				}
			}
			review := func() {
				t.Helper()
				w := formRequest(h, cookie, "POST", "/connections/custom/discover", url.Values{"skip_jev": {"1"}})
				match := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
				if w.Code != 200 || len(match) != 2 {
					t.Fatal("missing tool review")
				}
				if w := formRequest(h, cookie, "POST", "/connections/custom/tools", url.Values{"ticket": {match[1]}, "default_policy": {"allow"}, "policy_0": {"allow"}}); w.Code != 303 {
					t.Fatal("could not save referenced tool review")
				}
			}
			review()
			artifact := g.javascriptArtifact("custom")
			save(url.Values{"name": {"Renamed API credential"}})
			if g.javascriptArtifact("custom") != artifact {
				t.Fatal("label-only edit invalidated the adapter review")
			}
			var call callInput
			if err := json.Unmarshal([]byte(`{"request_id":"secret-bound-call","calls":[{"tool_id":"custom.read","arguments":{}}]}`), &call); err != nil {
				t.Fatal(err)
			}
			if o, err := g.submit(t.Context(), call); err != nil || o.Status != "ready" {
				t.Fatal("explicit adapter delegation unexpectedly requires raw-secret redemption", err)
			}
			// An executing call prevents rotation, so a broker cannot send with a
			// credential that changed after the parent operation was claimed.
			claimed, err := s.Claim(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			before := g.javascriptArtifact("custom")
			w := formRequest(h, cookie, "POST", "/secrets", url.Values{"id": {"api_key"}, "name": {"API credential"}, "policy": {"require_approval"}, "value": {"must-not-commit"}})
			if w.Code != 400 || g.javascriptArtifact("custom") != before {
				t.Fatal("failed rotation changed the active adapter")
			}
			if err := s.Finish(t.Context(), claimed, "succeeded", nil); err != nil {
				t.Fatal(err)
			}
			call.RequestID = "secret-queued-call"
			if _, err := g.submit(t.Context(), call); err != nil {
				t.Fatal(err)
			}
			for _, step := range scenario.steps {
				if step == nil {
					if w := formRequest(h, cookie, "POST", "/secrets/api_key/remove", nil); w.Code != 303 {
						t.Fatal("could not remove referenced secret")
					}
				} else {
					save(step)
				}
			}
			if o, err := s.Get(t.Context(), call.RequestID); err != nil || o.Status != "denied" {
				t.Fatal("secret change retained queued authority", err)
			}
			call.RequestID = "secret-after-change"
			if _, err := g.submit(t.Context(), call); err == nil {
				t.Fatal("secret change or reversion resurrected consent")
			}
			restored := g.cfg
			restored.Connections = nil
			if err := LoadCatalogue(t.Context(), &restored, s); err != nil {
				t.Fatal(err)
			}
			restarted, err := New(restored, s, m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.submit(t.Context(), call); err == nil {
				t.Fatal("restart resurrected old secret consent")
			}
			if page := formRequest(h, cookie, "GET", "/connections/custom/tools", nil); page.Code != 200 || strings.Contains(page.Body.String(), "original-api-key") {
				t.Fatal("secret change broke the management page or leaked a value")
			}
			review()
			_, err = g.submit(t.Context(), call)
			if (err == nil) != scenario.available {
				t.Fatalf("fresh review availability=%t, want %t", err == nil, scenario.available)
			}
		})
	}
}

func TestJavaScriptSecretRestrictions(t *testing.T) {
	g, s, backend := fixture(t)
	definition := &jsintegration.Definition{Origin: "https://api.example.com", Source: `export function read(){return {}}`, Generation: "fixture-generation", Tools: []jsintegration.Tool{{Name: "read", Handler: "read", InputSchema: map[string]any{"type": "object"}, OutputSchema: map[string]any{"type": "object"}}}}
	cfg := g.cfg
	cfg.Connections = []upstream.Connection{{ID: "custom", JavaScript: definition, ManagedJavaScript: true, SecretRef: "api_key"}}
	cfg.Integrations = []Integration{{ID: "api_key", Provider: secretProvider, Account: "Private credential", Credential: "fixture-api-key", Policy: "require_approval"}}
	cfg.PrivateConnections = map[string]bool{"api_key": true}
	cfg.Tools = []Tool{{ID: "custom.read", Connection: "custom", Name: "read", InputSchema: definition.Tools[0].InputSchema, Policy: "allow", Artifact: cfg.UpstreamConnections()[0].JavaScriptBinding()}}
	g, err := New(cfg, s, backend)
	if err != nil {
		t.Fatal(err)
	}
	var call callInput
	if err := json.Unmarshal([]byte(`{"request_id":"private-secret-call","calls":[{"tool_id":"custom.read","arguments":{}}]}`), &call); err != nil {
		t.Fatal(err)
	}
	identity := demoIdentity(cfg.AmpUserID)
	identity.ThreadVisibility = "thread_workspace_shared"
	if _, err := g.submit(withAmpIdentity(t.Context(), identity), call); err == nil {
		t.Fatal("adapter bypassed its secret's private-thread restriction")
	}
	identity.ThreadVisibility = "private"
	if o, err := g.submit(withAmpIdentity(t.Context(), identity), call); err != nil || !o.Private || o.Status != "ready" {
		t.Fatal("private-thread delegation was not preserved", err)
	}
	cfg.DisabledConnections = map[string]bool{"api_key": true}
	g, err = New(cfg, s, backend)
	if err != nil {
		t.Fatal(err)
	}
	call.RequestID = "disabled-secret-call"
	if _, err := g.submit(withAmpIdentity(t.Context(), identity), call); err == nil {
		t.Fatal("adapter bypassed its disabled secret")
	}
}

func TestJavaScriptInheritedPrivacy(t *testing.T) {
	for _, edit := range []string{"browser", "proposal"} {
		t.Run(edit, func(t *testing.T) {
			g, s, backend := fixture(t)
			bundle := `{"ID":"custom","Origin":"https://api.example.com","Source":"export function read(){return {}}","Tools":[{"Name":"read","Handler":"read","InputSchema":{"type":"object"},"OutputSchema":{"type":"object"}}]}`
			var upload javascriptUpload
			if err := json.Unmarshal([]byte(bundle), &upload); err != nil {
				t.Fatal(err)
			}
			definition := &jsintegration.Definition{Origin: upload.Origin, Source: upload.Source, Tools: upload.Tools, Generation: "initial"}
			cfg := g.cfg
			cfg.Connections = []upstream.Connection{{ID: "custom", JavaScript: definition, ManagedJavaScript: true, BearerToken: "old-inline-key"}}
			cfg.Integrations = []Integration{{ID: "api_key", Provider: secretProvider, Account: "Private credential", Credential: "private-api-key", Policy: "require_approval"}}
			cfg.PrivateConnections = map[string]bool{"api_key": true}
			cfg.Tools = nil
			g, err := New(cfg, s, backend)
			if err != nil {
				t.Fatal(err)
			}
			m, err := upstream.New(cfg.BaseURL, cfg.UpstreamConnections(), s)
			if err != nil {
				t.Fatal(err)
			}
			h, cookie := adminUI(t, g, m)
			if _, err := s.Submit(t.Context(), store.Operation{ID: "historical", Connection: "custom", Status: "succeeded", Result: json.RawMessage(`{"value":"earlier-result"}`)}); err != nil {
				t.Fatal(err)
			}
			if w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript/custom", bundle, "", g.javascriptArtifact("custom"), map[string]string{"secret_ref": "api_key"}); w.Code != 303 {
				t.Fatalf("private rebinding: %d %s", w.Code, w.Body.String())
			}
			if o, err := s.Get(t.Context(), "historical"); err != nil || !o.Private {
				t.Fatal("inherited privacy did not durably protect earlier results", err)
			}
			if edit == "browser" {
				w := formRequest(h, cookie, "GET", "/connections/custom/tools", nil)
				match := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
				if len(match) != 2 || strings.Contains(w.Body.String(), `name="private_connection" value="true" checked`) || !strings.Contains(w.Body.String(), "The stored secret requires private solo threads") {
					t.Fatal("inherited privacy presented as an explicit editable setting")
				}
				if w := formRequest(h, cookie, "POST", "/connections/custom/tools", url.Values{"ticket": {match[1]}, "default_policy": {"deny"}}); w.Code != 303 {
					t.Fatalf("policy save: %d %s", w.Code, w.Body.String())
				}
			} else {
				proposal, err := g.proposePolicies(t.Context(), policyInput{Changes: []policyChange{{Connection: "custom", Default: "deny"}}})
				if err != nil {
					t.Fatal(err)
				}
				u, _ := url.Parse(proposal.ReviewURL)
				if w := formRequest(h, cookie, "GET", u.Path, nil); !strings.Contains(w.Body.String(), "The stored secret requires private solo threads") {
					t.Fatal("proposal omitted inherited restriction")
				}
				if w := formRequest(h, cookie, "POST", u.Path+"/apply", nil); w.Code != 303 {
					t.Fatalf("proposal apply: %d %s", w.Code, w.Body.String())
				}
			}
			var restored Config
			if err := LoadCatalogue(t.Context(), &restored, s); err != nil || restored.PrivateConnections["custom"] {
				t.Fatal("policy-only edit persisted inherited privacy as an explicit setting", err)
			}
			if w := javascriptUploadRequest(t, h, cookie, "/integrations/javascript/custom", bundle, "nonprivate-key", g.javascriptArtifact("custom")); w.Code != 303 {
				t.Fatalf("public rebinding: %d %s", w.Code, w.Body.String())
			}
			shared := demoIdentity(cfg.AmpUserID)
			shared.ThreadVisibility = "thread_workspace_shared"
			if _, err := g.getOperation(withAmpIdentity(t.Context(), shared), "historical"); err == nil {
				t.Fatal("rebinding exposed historically protected results")
			}
			if o, err := g.getOperation(withAmpIdentity(t.Context(), demoIdentity(cfg.AmpUserID)), "historical"); err != nil || !strings.Contains(string(o.Result), "earlier-result") {
				t.Fatal("private owner lost historical result", err)
			}
		})
	}
}

func TestJavaScriptCandidateRequiresFreshReview(t *testing.T) {
	t.Setenv("JS_REVIEW_TOKEN", "fake-token")
	g, s, b := fixture(t)
	definition := &jsintegration.Definition{Origin: "https://api.example.com", Source: `export function write(a) {return a}`, Tools: []jsintegration.Tool{{Name: "write", Handler: "write", Description: "Write", InputSchema: map[string]any{"type": "object"}, OutputSchema: map[string]any{"type": "object"}}}}
	g.cfg.Connections = []upstream.Connection{{ID: "notes", TokenEnv: "JS_REVIEW_TOKEN", JavaScript: definition}}
	g.cfg.Tools = []Tool{{ID: "notes.write", Connection: "notes", Name: "write", Description: "Write", InputSchema: definition.Tools[0].InputSchema, Policy: "allow", Artifact: definition.Binding("fake-token")}}
	// The source bundle changes without a schema or description change.
	definition.Source += `; // candidate version two`
	var err error
	g, err = New(g.cfg, s, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.submit(t.Context(), input("stale-js-call", "test")); err == nil {
		t.Fatal("unreviewed code was callable")
	}
	m, err := upstream.New(g.cfg.BaseURL, g.cfg.Connections, s)
	if err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g, m)
	w := formRequest(h, cookie, "POST", "/connections/notes/discover", url.Values{})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Changed") || !strings.Contains(w.Body.String(), "Source and HTTP capabilities") {
		t.Fatalf("no changed review: %d %s", w.Code, w.Body.String())
	}
	match := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if len(match) != 2 {
		t.Fatal("no ticket")
	}
	draft := g.drafts[match[1]]
	if len(draft.Tools) != 1 || draft.Tools[0].Policy != "require_approval" || draft.Tools[0].Artifact == g.cfg.Tools[0].Artifact {
		t.Fatalf("old authority survived: %+v", draft)
	}
	w = formRequest(h, cookie, "POST", "/connections/notes/tools", url.Values{"ticket": {match[1]}, "default_policy": {"allow"}, "policy_0": {"require_approval"}})
	if w.Code != 303 {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	o, err := g.submit(t.Context(), input("reviewed-js-call", "test"))
	if err != nil || o.Status != "pending" {
		t.Fatalf("not callable after review: %+v %v", o, err)
	}
	if err := s.Decide(t.Context(), o.ID, "owner", true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JS_REVIEW_TOKEN", "different-generation")
	if _, err := g.submit(t.Context(), input("changed-js-token", "test")); err == nil {
		t.Fatal("credential rotation retained review")
	}
	runWorker(t, g)
	await(t, s, o.ID, "denied")
	if b.calls.Load() != 0 {
		t.Fatal("stale authority reached backend")
	}
}

func TestJavaScriptChangedBundlePreservesBlocks(t *testing.T) {
	t.Setenv("JS_REVIEW_TOKEN", "fake-token")
	for _, policy := range []string{"deny", ""} {
		t.Run("saved-policy-"+policy, func(t *testing.T) {
			g, s, b := fixture(t)
			definition := &jsintegration.Definition{Origin: "https://api.example.com", Source: `export function write(a) {return a}`, Tools: []jsintegration.Tool{{Name: "write", Handler: "write", InputSchema: map[string]any{"type": "object"}, OutputSchema: map[string]any{"type": "object"}}}}
			g.cfg.Connections = []upstream.Connection{{ID: "notes", TokenEnv: "JS_REVIEW_TOKEN", JavaScript: definition}}
			g.cfg.ToolDefaults = map[string]string{"notes": "deny"}
			g.cfg.Tools = []Tool{{ID: "notes.write", Connection: "notes", Name: "write", InputSchema: definition.Tools[0].InputSchema, Policy: policy, Artifact: definition.Binding("fake-token")}}
			definition.Source += "; // changed"
			var err error
			g, err = New(g.cfg, s, b)
			if err != nil {
				t.Fatal(err)
			}
			m, err := upstream.New(g.cfg.BaseURL, g.cfg.Connections, s)
			if err != nil {
				t.Fatal(err)
			}
			h, cookie := adminUI(t, g, m)
			w := formRequest(h, cookie, "POST", "/connections/notes/discover", url.Values{})
			if w.Code != 200 {
				t.Fatalf("discovery: %d", w.Code)
			}
			match := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
			if len(match) != 2 {
				t.Fatal("no review ticket")
			}
			tools := g.drafts[match[1]].Tools
			if len(tools) != 1 || tools[0].Policy != "deny" {
				t.Fatalf("block lost after artifact change: %+v", tools)
			}
		})
	}
}

func TestJavaScriptInstallTransitionsNeverRestoreConsent(t *testing.T) {
	_, s, _ := fixture(t)
	t.Setenv("JS_REVIEW_TOKEN", "fake-token")
	dir := t.TempDir()
	file := filepath.Join(dir, "integration.js")
	load := func(source string) Config {
		t.Helper()
		if err := os.WriteFile(file, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		cfg := Config{AmpUserID: "owner", Connections: []upstream.Connection{{ID: "js", TokenEnv: "JS_REVIEW_TOKEN", JavaScript: &jsintegration.Definition{Origin: "https://api.example.com", SourceFile: file, Tools: []jsintegration.Tool{{Name: "read", Handler: "read", InputSchema: map[string]any{"type": "object"}, OutputSchema: map[string]any{"type": "object"}}}}}}}
		if err := LoadJavaScript(&cfg); err != nil {
			t.Fatal(err)
		}
		if err := LoadCatalogue(t.Context(), &cfg, s); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	source := `export function read() {return {v:1}}`
	a := load(source)
	first := a.Connections[0].JavaScript.Binding("fake-token")
	a.Tools = []Tool{{ID: "js.read", Connection: "js", Name: "read", InputSchema: map[string]any{"type": "object"}, Policy: "deny", Artifact: first}}
	raw, _ := json.Marshal(catalogue{Connections: a.Connections, Tools: a.Tools})
	if err := s.SaveCatalogue(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	same := load(source)
	if same.Connections[0].JavaScript.Binding("fake-token") != first {
		t.Fatal("unchanged startup invalidated review")
	}
	candidate := load(source + "; // version two")
	if candidate.Connections[0].JavaScript.Binding("fake-token") == first {
		t.Fatal("code change kept generation")
	}
	reverted := load(source)
	if reverted.Connections[0].JavaScript.Binding("fake-token") == first {
		t.Fatal("A-B-A restored consent")
	}
	if len(reverted.Tools) != 1 || reverted.Tools[0].Policy != "deny" {
		t.Fatal("lost saved block")
	}
	retained := reverted.Connections[0].JavaScript.Source
	if err := os.WriteFile(file, []byte("throw new Error('mutable file')"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := upstream.New("http://localhost", reverted.Connections, s)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := m.ListTools(context.Background(), "js")
	if err != nil || len(tools) != 1 || reverted.Connections[0].JavaScript.Source != retained {
		t.Fatalf("reread mutable source: %v %v", tools, err)
	}
	removed := Config{}
	if err := LoadCatalogue(t.Context(), &removed, s); err != nil {
		t.Fatal(err)
	}
	if len(removed.Connections) != 0 || len(removed.Tools) != 0 {
		t.Fatal("removed static code restored from saved catalogue")
	}
	readded := load(source)
	if readded.Connections[0].JavaScript.Generation == reverted.Connections[0].JavaScript.Generation {
		t.Fatal("remove-readd restored generation")
	}
}

func TestJavaScriptConnectionCanBeDisabledButNotRemoved(t *testing.T) {
	t.Setenv("JS_REVIEW_TOKEN", "fake-token")
	g, s, b := fixture(t)
	definition := &jsintegration.Definition{Origin: "https://api.example.com", Source: `export function write(a) {return a}`, Tools: []jsintegration.Tool{{Name: "write", Handler: "write", Description: "Write", InputSchema: map[string]any{"type": "object"}, OutputSchema: map[string]any{"type": "object"}}}}
	g.cfg.Connections = []upstream.Connection{{ID: "notes", TokenEnv: "JS_REVIEW_TOKEN", JavaScript: definition}}
	g.cfg.Tools = []Tool{{ID: "notes.write", Connection: "notes", Name: "write", Description: "Write", InputSchema: definition.Tools[0].InputSchema, Policy: "allow", Artifact: definition.Binding("fake-token")}}
	g, err := New(g.cfg, s, b)
	if err != nil {
		t.Fatal(err)
	}
	m, err := upstream.New(g.cfg.BaseURL, g.cfg.Connections, s)
	if err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g, m)
	if w := formRequest(h, cookie, "GET", "/connections/notes/settings", nil); w.Code != 200 || strings.Contains(w.Body.String(), `action="/connections/notes/remove"`) || !strings.Contains(w.Body.String(), `action="/connections/notes/disable"`) {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}
	if w := formRequest(h, cookie, "POST", "/connections/notes/remove", url.Values{"confirm": {"remove"}}); w.Code != 409 || !g.remoteConnection("notes") {
		t.Fatalf("removed operator-installed connection: %d", w.Code)
	}
	if w := formRequest(h, cookie, "POST", "/connections/notes/disable", nil); w.Code != 303 {
		t.Fatalf("disable: %d %s", w.Code, w.Body.String())
	}
	if _, err := g.submit(t.Context(), input("disabled-js-call", "test")); err == nil {
		t.Fatal("disabled JavaScript connection was callable")
	}
}

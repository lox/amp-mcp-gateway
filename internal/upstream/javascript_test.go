package upstream

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/jsintegration"
	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestJavaScriptHTTPAuthority(t *testing.T) {
	t.Setenv("JS_BROKER_TOKEN", "fake-broker-token")
	for _, tt := range []struct {
		name, request string
		allowed       bool
	}{
		{"granted", `{"method":"POST","path":"/allowed","query":{"page":"2"},"headers":{"Accept":"application/vnd.example+json"},"body":{"x":3}}`, true},
		{"duplicate header", `{"method":"POST","path":"/allowed","headers":{"Accept":"application/json","accept":"text/plain"}}`, false},
		{"wrong method", `{"method":"DELETE","path":"/allowed"}`, false},
		{"wrong path", `{"method":"POST","path":"/other"}`, false},
		{"absolute URL", `{"method":"POST","path":"https://evil.example/allowed"}`, false},
		{"network path", `{"method":"POST","path":"//evil.example/allowed"}`, false},
		{"encoded traversal", `{"method":"POST","path":"/allowed/%2e%2e/private"}`, false},
		{"traversal", `{"method":"POST","path":"/allowed/../private"}`, false},
		{"query in path", `{"method":"POST","path":"/allowed?admin=1"}`, false},
		{"auth header", `{"method":"POST","path":"/allowed","headers":{"Authorization":"Bearer selected-by-js"}}`, false},
		{"host header", `{"method":"POST","path":"/allowed","headers":{"Host":"evil.example"}}`, false},
		{"cookies", `{"method":"POST","path":"/allowed","headers":{"cookie":"secret"}}`, false},
		{"account selector", `{"method":"POST","path":"/allowed","account":"other-owner"}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, err := store.Open(filepath.Join(t.TempDir(), "ledger.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			o := store.Operation{ID: "broker-test", Status: "running", Created: time.Now().Unix(), Expires: time.Now().Add(time.Minute).Unix()}
			if _, err := s.Submit(t.Context(), o); err != nil {
				t.Fatal(err)
			}
			definition := &jsintegration.Definition{Origin: "https://api.example.com", Source: `export async function run(a,ctx){await ctx.http.request(` + tt.request + `); return 7}`, Tools: []jsintegration.Tool{{Name: "run", Handler: "run", InputSchema: map[string]any{"type": "object"}, OutputSchema: map[string]any{"type": "integer"}, HTTP: []jsintegration.Grant{{Method: "POST", Path: "/allowed"}}}}}
			m, err := New("http://localhost", []Connection{{ID: "js", TokenEnv: "JS_BROKER_TOKEN", JavaScript: definition}}, s)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			old := javascriptTransport
			javascriptTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != "https://api.example.com/allowed?page=2" || r.Header.Get("Authorization") != "Bearer fake-broker-token" {
					t.Errorf("wrong authenticated destination %s", r.URL)
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
			})
			defer func() { javascriptTransport = old }()
			result, err := m.Call(WithOperation(t.Context(), o.ID, definition.Binding("fake-broker-token")), "js", "run", map[string]any{})
			if err != nil || result == nil || result.IsError == tt.allowed {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			attempts, err := s.HTTPAttempts(t.Context(), o.ID)
			if err != nil {
				t.Fatal(err)
			}
			expected := 0
			if tt.allowed {
				expected = 1
			}
			if calls != expected || len(attempts) != expected {
				t.Fatalf("calls=%d journal=%d expected=%d", calls, len(attempts), expected)
			}
			if tt.allowed && string(attempts[0].Request) != `{"method":"POST","url":"https://api.example.com/allowed?page=2","headers":{"Accept":"application/vnd.example+json","Content-Type":"application/json"},"body":{"x":3}}` {
				t.Fatalf("journal request = %s", attempts[0].Request)
			}
		})
	}
}

func TestJavaScriptHTTPNeverRedirectsOrReplays(t *testing.T) {
	t.Setenv("JS_BROKER_TOKEN", "fake-broker-token")
	for _, mode := range []string{"redirect", "lost", "oversized", "too many"} {
		t.Run(mode, func(t *testing.T) {
			s, err := store.Open(filepath.Join(t.TempDir(), "ledger.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			o := store.Operation{ID: "broker-limits", Status: "running", Created: time.Now().Unix(), Expires: time.Now().Add(time.Minute).Unix()}
			if _, err := s.Submit(t.Context(), o); err != nil {
				t.Fatal(err)
			}
			definition := &jsintegration.Definition{Origin: "https://api.example.com", Source: `export async function run(a,ctx){for(let i=0;i<11;i++) await ctx.http.request({method:'GET',path:'/allowed'}); return 7}`, Tools: []jsintegration.Tool{{Name: "run", Handler: "run", InputSchema: map[string]any{"type": "object"}, OutputSchema: map[string]any{"type": "integer"}, HTTP: []jsintegration.Grant{{Method: "GET", Path: "/allowed"}}}}}
			if mode == "redirect" {
				definition.Source = `export async function run(a,ctx) {const r=await ctx.http.request({method:'GET',path:'/allowed'});return r.status}`
			}
			m, err := New("http://localhost", []Connection{{ID: "js", TokenEnv: "JS_BROKER_TOKEN", JavaScript: definition}}, s)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			old := javascriptTransport
			javascriptTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if mode == "lost" {
					return nil, errors.New("lost after possible write")
				}
				status := 200
				header := make(http.Header)
				body := `{}`
				if mode == "redirect" {
					status = 302
					header.Set("Location", "https://evil.example/steal")
				}
				if mode == "oversized" {
					body = `"` + strings.Repeat("x", 1<<20) + `"`
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})
			defer func() { javascriptTransport = old }()
			result, err := m.Call(WithOperation(context.Background(), o.ID, definition.Binding("fake-broker-token")), "js", "run", map[string]any{})
			if mode == "redirect" {
				if err != nil || result == nil || result.IsError {
					t.Fatalf("redirect status not returned as data: %+v %v", result, err)
				}
			} else if err == nil || result != nil {
				t.Fatalf("possible dispatch did not remain unknown: %+v %v", result, err)
			}
			want := 1
			if mode == "too many" {
				want = 10
			}
			if calls != want {
				t.Fatalf("requests=%d expected=%d", calls, want)
			}
			attempts, err := s.HTTPAttempts(t.Context(), o.ID)
			if err != nil || len(attempts) != want {
				t.Fatalf("attempts=%d err=%v", len(attempts), err)
			}
		})
	}
}

func TestJavaScriptFormAuthParamGrantsAndTextResponses(t *testing.T) {
	for _, tt := range []struct {
		name, request string
		credential    string
		auth          *jsintegration.Auth
		responseBody  string
		allowed       bool
		uncertain     bool
	}{
		{
			name:         "form auth and text response",
			request:      `{"method":"POST","path":"/rpc","form":{"Action":"read","Domain":"example.com"},"responseType":"text"}`,
			auth:         &jsintegration.Auth{Form: "ApiKey"},
			responseBody: `<Result Value="42" Id="9007199254740993" />`,
			allowed:      true,
		},
		{
			name:         "header auth",
			request:      `{"method":"POST","path":"/rpc","form":{"Action":"read"},"responseType":"text"}`,
			auth:         &jsintegration.Auth{Header: "X-Api-Key"},
			responseBody: `<Result Value="42" />`,
			allowed:      true,
		},
		{
			name:       "invalid header credential fails before journaling",
			request:    `{"method":"POST","path":"/rpc","form":{"Action":"read"},"responseType":"text"}`,
			auth:       &jsintegration.Auth{Header: "X-Api-Key"},
			credential: "control\x00character",
		},
		{
			name:         "form credential is not a header",
			request:      `{"method":"POST","path":"/rpc","form":{"Action":"read"},"responseType":"text"}`,
			auth:         &jsintegration.Auth{Form: "ApiKey"},
			credential:   "control\x00character",
			responseBody: `<Result Value="42" />`,
			allowed:      true,
		},
		{
			name:         "query pinned param",
			request:      `{"method":"POST","path":"/rpc","query":{"Action":"read"},"responseType":"text"}`,
			auth:         &jsintegration.Auth{Header: "X-Api-Key"},
			responseBody: `<Result Value="42" />`,
			allowed:      true,
		},
		{
			name:         "json media type with parameters",
			request:      `{"method":"POST","path":"/rpc","query":{"Action":"read"},"headers":{"Content-Type":"application/vnd.api+json; charset=utf-8"},"body":{"filter":"open"},"responseType":"text"}`,
			auth:         &jsintegration.Auth{Header: "X-Api-Key"},
			responseBody: `<Result Value="42" />`,
			allowed:      true,
		},
		{
			name:    "raw form body cannot bypass pinned query",
			request: `{"method":"POST","path":"/rpc","query":{"Action":"read"},"headers":{"Content-Type":"application/x-www-form-urlencoded"},"body":"&Action=write&","responseType":"text"}`,
			auth:    &jsintegration.Auth{Header: "X-Api-Key"},
		},
		{
			name:         "markup heavy text response",
			request:      `{"method":"POST","path":"/rpc","form":{"Action":"read"},"responseType":"text"}`,
			auth:         &jsintegration.Auth{Form: "ApiKey"},
			responseBody: `<Result Value="42" />` + strings.Repeat("<x/>", 160<<10),
			allowed:      true,
		},
		{
			name:    "wrong pinned param",
			request: `{"method":"POST","path":"/rpc","form":{"Action":"write"},"responseType":"text"}`,
			auth:    &jsintegration.Auth{Form: "ApiKey"},
		},
		{
			name:    "missing pinned param",
			request: `{"method":"POST","path":"/rpc","form":{"Domain":"example.com"},"responseType":"text"}`,
			auth:    &jsintegration.Auth{Form: "ApiKey"},
		},
		{
			name:    "case duplicate param",
			request: `{"method":"POST","path":"/rpc","form":{"Action":"read","action":"write"},"responseType":"text"}`,
			auth:    &jsintegration.Auth{Form: "ApiKey"},
		},
		{
			name:    "query and form duplicate param",
			request: `{"method":"POST","path":"/rpc","query":{"Action":"write"},"form":{"Action":"read"},"responseType":"text"}`,
			auth:    &jsintegration.Auth{Form: "ApiKey"},
		},
		{
			name:    "adapter sets form auth field",
			request: `{"method":"POST","path":"/rpc","form":{"Action":"read","apikey":"selected-by-js"},"responseType":"text"}`,
			auth:    &jsintegration.Auth{Form: "ApiKey"},
		},
		{
			name:    "adapter sets query auth field",
			request: `{"method":"POST","path":"/rpc","query":{"apikey":"selected-by-js"},"form":{"Action":"read"},"responseType":"text"}`,
			auth:    &jsintegration.Auth{Form: "ApiKey"},
		},
		{
			name:    "adapter sets custom auth header",
			request: `{"method":"POST","path":"/rpc","headers":{"x-api-key":"selected-by-js"},"form":{"Action":"read"},"responseType":"text"}`,
			auth:    &jsintegration.Auth{Header: "X-Api-Key"},
		},
		{
			name:    "form and json body together",
			request: `{"method":"POST","path":"/rpc","form":{"Action":"read"},"body":{"x":1},"responseType":"text"}`,
			auth:    &jsintegration.Auth{Form: "ApiKey"},
		},
		{
			name:         "invalid utf8 text response",
			request:      `{"method":"POST","path":"/rpc","form":{"Action":"read"},"responseType":"text"}`,
			auth:         &jsintegration.Auth{Form: "ApiKey"},
			responseBody: string([]byte{0xff, 0xfe}),
			allowed:      true,
			uncertain:    true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, err := store.Open(filepath.Join(t.TempDir(), "ledger.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			o := store.Operation{ID: "broker-form-test", Status: "running", Created: time.Now().Unix(), Expires: time.Now().Add(time.Minute).Unix()}
			if _, err := s.Submit(t.Context(), o); err != nil {
				t.Fatal(err)
			}
			definition := &jsintegration.Definition{
				Origin: "https://rpc.example.com",
				Auth:   tt.auth,
				Source: `export async function run(a,ctx){const r = await ctx.http.request(` + tt.request + `); return r.text.length === a.length && r.text.includes('Value="42"') ? 42 : 0}`,
				Tools: []jsintegration.Tool{{
					Name: "run", Handler: "run",
					InputSchema:  map[string]any{"type": "object"},
					OutputSchema: map[string]any{"type": "integer"},
					HTTP:         []jsintegration.Grant{{Method: "POST", Path: "/rpc", Params: map[string]string{"Action": "read"}}},
				}},
			}
			credential := tt.credential
			if credential == "" {
				credential = "fake-form-secret"
			}
			connection := Connection{ID: "rpc", SecretRef: "api_key", BearerToken: credential, JavaScript: definition}
			m, err := New("http://localhost", []Connection{connection}, s)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			old := javascriptTransport
			javascriptTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Header.Get("Authorization") != "" {
					t.Errorf("unexpected Authorization header: %q", r.Header.Get("Authorization"))
				}
				if r.URL.RawQuery == "" && r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Errorf("wrong Content-Type: %q", r.Header.Get("Content-Type"))
				}
				b, _ := io.ReadAll(r.Body)
				if tt.auth.Form != "" {
					if !strings.Contains(string(b), "ApiKey="+url.QueryEscape(credential)) || strings.Contains(r.URL.RawQuery, credential) {
						t.Errorf("missing or misplaced form credential: url=%s body=%s", r.URL, b)
					}
				}
				if tt.auth.Header != "" && r.Header.Get("X-Api-Key") != credential {
					t.Errorf("missing custom auth header: %v", r.Header)
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tt.responseBody)), Request: r}, nil
			})
			defer func() { javascriptTransport = old }()
			result, err := m.Call(WithOperation(t.Context(), o.ID, connection.JavaScriptBinding()), "rpc", "run", map[string]any{"length": len(tt.responseBody)})
			if tt.uncertain {
				if err == nil || result != nil {
					t.Fatalf("expected uncertain failure after dispatch, got result=%+v err=%v", result, err)
				}
			} else if err != nil || result == nil || result.IsError == tt.allowed {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if tt.allowed && !tt.uncertain && result.Content[0].(*mcp.TextContent).Text != "42" {
				t.Fatalf("text response did not reach the guest: %+v", result)
			}
			attempts, err := s.HTTPAttempts(t.Context(), o.ID)
			if err != nil {
				t.Fatal(err)
			}
			expected := 0
			if tt.allowed {
				expected = 1
			}
			if calls != expected || len(attempts) != expected {
				t.Fatalf("calls=%d journal=%d expected=%d", calls, len(attempts), expected)
			}
			if tt.allowed {
				if strings.Contains(string(attempts[0].Request), credential) || strings.Contains(strings.ToLower(string(attempts[0].Request)), "apikey") || strings.Contains(strings.ToLower(string(attempts[0].Request)), "x-api-key") {
					t.Fatalf("secret leaked into journal: %s", attempts[0].Request)
				}
				if !tt.uncertain {
					var journalResp struct {
						Status int    `json:"status"`
						Text   string `json:"text"`
					}
					if err := json.Unmarshal(attempts[0].Response, &journalResp); err != nil || journalResp.Status != 200 || journalResp.Text != tt.responseBody {
						t.Fatalf("journal response = %s (%v)", attempts[0].Response, err)
					}
				}
			}
		})
	}
}

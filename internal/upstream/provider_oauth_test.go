package upstream

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

type oauthMetadataTransport struct {
	issuer, authorize, token string
	resource, scope          string
	t                        *testing.T
}

type unsafeRegistrationTransport struct{ t *testing.T }

func (m unsafeRegistrationTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	m.t.Helper()
	if r.Method != http.MethodGet {
		m.t.Fatalf("registration attempted before endpoint validation: %s %s", r.Method, r.URL)
	}
	body := `{}`
	if strings.Contains(r.URL.Path, "/.well-known/oauth-protected-resource") {
		body = `{"resource":"https://mcp.example/mcp","authorization_servers":["https://oauth.example"]}`
	} else if strings.Contains(r.URL.Path, "/.well-known/") {
		body = `{"issuer":"https://oauth.example","authorization_endpoint":"https://login.example:8443/authorize","token_endpoint":"https://tokens.example/token","registration_endpoint":"https://oauth.example/register","response_types_supported":["code"],"code_challenge_methods_supported":["S256"]}`
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (m oauthMetadataTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	m.t.Helper()
	if r.Method != "GET" {
		m.t.Fatalf("discovery sent unexpected %s request", r.Method)
	}
	status, body := 404, `{}`
	if strings.Contains(r.URL.Path, "/.well-known/oauth-protected-resource") {
		status = 200
		raw, _ := json.Marshal(map[string]any{"resource": m.resource, "authorization_servers": []string{m.issuer}, "scopes_supported": []string{m.scope}})
		body = string(raw)
	} else if strings.Contains(r.URL.Path, "/.well-known/") {
		status = 200
		raw, _ := json.Marshal(map[string]any{"issuer": strings.TrimSuffix(m.issuer, "/"), "authorization_endpoint": m.authorize, "token_endpoint": m.token, "response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"}})
		body = string(raw)
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestGoogleOAuthDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name, issuer, authorize, token string
		wantOK                         bool
	}{
		{"Google", "https://accounts.google.com/", "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &http.Client{Transport: oauthMetadataTransport{tc.issuer, tc.authorize, tc.token, "https://sheetsmcp.googleapis.com/mcp/v1", "https://www.googleapis.com/auth/spreadsheets.readonly", t}}
			o, err := discoverOAuth(t.Context(), "https://sheetsmcp.googleapis.com/mcp/v1", "https://gateway.example/connections/sheets/callback", "existing-client", "fixture-secret", h, true)
			if (err == nil) != tc.wantOK {
				t.Fatalf("success=%v, error=%v", err == nil, err)
			}
			if !tc.wantOK {
				return
			}
			if o.AuthStyle != oauth2.AuthStyleInParams || o.Resource != "https://sheetsmcp.googleapis.com/mcp/v1" || len(o.Scopes) != 1 {
				t.Fatalf("incorrect config: auth style=%v resource=%q scopes=%v", o.AuthStyle, o.Resource, o.Scopes)
			}
			m, err := New("https://gateway.example", []Connection{{ID: "sheets", URL: o.Resource, OAuth: o}}, &memoryStore{data: map[string][]byte{}})
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			m.Register(mux)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/connections/sheets/connect", nil))
			location := authorizationLocation(t, w)
			q := location.Query()
			for key, want := range map[string]string{"access_type": "offline", "prompt": "consent", "token_access_type": "", "code_challenge_method": "S256", "client_id": "existing-client", "redirect_uri": "https://gateway.example/connections/sheets/callback", "scope": "https://www.googleapis.com/auth/spreadsheets.readonly"} {
				if q.Get(key) != want {
					t.Errorf("%s=%q, want %q", key, q.Get(key), want)
				}
			}
			if q.Get("state") == "" || q.Get("code_challenge") == "" || q.Has("client_secret") {
				t.Fatal("unsafe authorization URL")
			}
		})
	}
}

func TestDropboxOAuthDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name, issuer, authorize, token string
		wantOK                         bool
	}{
		{"Dropbox", "https://www.dropbox.com", "https://www.dropbox.com/oauth2/authorize", "https://api.dropboxapi.com/oauth2/token", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &http.Client{Transport: oauthMetadataTransport{tc.issuer, tc.authorize, tc.token, "https://mcp.dropbox.com/mcp", "files.metadata.read", t}}
			o, err := discoverOAuth(t.Context(), "https://mcp.dropbox.com/mcp", "https://gateway.example/connections/dropbox/callback", "existing-client", "fixture-secret", h, true)
			if (err == nil) != tc.wantOK {
				t.Fatalf("success=%v, error=%v", err == nil, err)
			}
			if !tc.wantOK {
				return
			}
			m, err := New("https://gateway.example", []Connection{{ID: "dropbox", URL: o.Resource, OAuth: o}}, &memoryStore{data: map[string][]byte{}})
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			m.Register(mux)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("POST", "/connections/dropbox/connect", nil))
			location := authorizationLocation(t, w)
			q := location.Query()
			for key, want := range map[string]string{"token_access_type": "offline", "access_type": "", "prompt": "", "code_challenge_method": "S256", "client_id": "existing-client", "redirect_uri": "https://gateway.example/connections/dropbox/callback", "scope": "files.metadata.read", "resource": "https://mcp.dropbox.com/mcp"} {
				if q.Get(key) != want {
					t.Errorf("%s=%q, want %q", key, q.Get(key), want)
				}
			}
			if q.Get("state") == "" || q.Get("code_challenge") == "" || q.Has("client_secret") {
				t.Fatal("unsafe authorization URL")
			}
		})
	}
}

func TestNamecheapOAuthDiscovery(t *testing.T) {
	// Namecheap sends no challenge on GET and names its resource with a trailing slash.
	h := &http.Client{Transport: oauthMetadataTransport{"https://www.namecheap.com", "https://www.namecheap.com/connect/authorize", "https://www.namecheap.com/connect/token", "https://mcp.namecheap.com/", "mcp.namecheap.com.read", t}}
	o, err := discoverOAuth(t.Context(), "https://mcp.namecheap.com/mcp", "https://gateway.example/connections/namecheap/callback", "existing-client", "", h, true)
	if err != nil {
		t.Fatal(err)
	}
	if o.Resource != "https://mcp.namecheap.com/" || o.AuthURL != "https://www.namecheap.com/connect/authorize" || o.TokenURL != "https://www.namecheap.com/connect/token" {
		t.Fatalf("incorrect config: resource=%q auth=%q token=%q", o.Resource, o.AuthURL, o.TokenURL)
	}
}

func TestSplitOriginOAuthDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name, issuer, authorize, token string
	}{
		{"three origins", "https://oauth.example", "https://login.example/authorize", "https://tokens.example/token"},
		{"X", "https://api.x.com", "https://x.com/i/oauth2/authorize", "https://api.x.com/2/oauth2/token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &http.Client{Transport: oauthMetadataTransport{tc.issuer, tc.authorize, tc.token, "https://api.x.com/mcp", "tweet.read", t}}
			o, err := discoverOAuth(t.Context(), "https://api.x.com/mcp", "https://gateway.example/connections/x/callback", "existing-client", "", h, true)
			if err != nil {
				t.Fatal(err)
			}
			if o.AuthStyle != oauth2.AuthStyleInParams || o.Resource != "https://api.x.com/mcp" || strings.Join(o.Scopes, " ") != "tweet.read" {
				t.Fatalf("incorrect config: auth style=%v resource=%q scopes=%v", o.AuthStyle, o.Resource, o.Scopes)
			}
			m, err := New("https://gateway.example", []Connection{{ID: "x", URL: o.Resource, OAuth: o, PublicOnly: true}}, &memoryStore{data: map[string][]byte{}})
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			m.Register(mux)
			unreviewed := httptest.NewRecorder()
			mux.ServeHTTP(unreviewed, httptest.NewRequest(http.MethodPost, "/connections/x/connect", nil))
			if unreviewed.Code != http.StatusBadRequest || !strings.Contains(unreviewed.Body.String(), "review the OAuth endpoints") {
				t.Fatal("public OAuth connected without endpoint review")
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/connections/x/connect", strings.NewReader("reviewed_endpoints=true"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			mux.ServeHTTP(w, r)
			location := authorizationLocation(t, w)
			q := location.Query()
			for key, want := range map[string]string{"access_type": "", "prompt": "", "token_access_type": "", "code_challenge_method": "S256", "client_id": "existing-client", "redirect_uri": "https://gateway.example/connections/x/callback", "scope": "tweet.read", "resource": "https://api.x.com/mcp"} {
				if q.Get(key) != want {
					t.Errorf("%s=%q, want %q", key, q.Get(key), want)
				}
			}
			if q.Get("state") == "" || q.Get("code_challenge") == "" || q.Has("client_secret") {
				t.Fatal("unsafe authorization URL")
			}
			if location.Scheme+"://"+location.Host+location.Path != tc.authorize {
				t.Fatalf("authorization destination=%q, want %q", location.Scheme+"://"+location.Host+location.Path, tc.authorize)
			}
		})
	}
	h := &http.Client{Transport: oauthMetadataTransport{"https://api.x.com", "https://x.com/i/oauth2/authorize", "https://api.x.com/2/oauth2/token", "https://api.x.com/mcp", "tweet.read", t}}
	if _, err := discoverOAuth(t.Context(), "https://api.x.com/mcp", "https://gateway.example/connections/x/callback", "", "", h, true); !errors.Is(err, ErrOAuthClientIDRequired) {
		t.Fatalf("missing registration endpoint error = %v", err)
	}
}

func TestPublicDiscoveryValidatesEndpointsBeforeRegistration(t *testing.T) {
	h := &http.Client{Transport: unsafeRegistrationTransport{t}}
	_, err := discoverOAuth(t.Context(), "https://mcp.example/mcp", "https://gateway.example/callback", "", "", h, true)
	if err == nil || !strings.Contains(err.Error(), "OAuth authorization endpoint") {
		t.Fatalf("unsafe authorization endpoint accepted: %v", err)
	}
}

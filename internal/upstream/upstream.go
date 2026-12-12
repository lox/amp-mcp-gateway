// Package upstream connects the gateway to explicitly configured remote MCP servers.
package upstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/jsintegration"
	"github.com/coder/websocket"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"
)

const (
	requestTimeout = 30 * time.Second
	stateLifetime  = 10 * time.Minute
)

// Connection describes one remote MCP endpoint and its authentication.
type Connection struct {
	ID       string
	URL      string
	Account  string
	TokenEnv string
	// Browser marked the removed native Chrome connection in saved catalogues.
	// It stays because every tool's approval binding digest serializes it.
	Browser    bool
	OAuth      *OAuthConfig
	JavaScript *jsintegration.Definition `json:",omitempty"`
	// ManagedJavaScript identifies owner-uploaded bundles, retained independently of startup files.
	ManagedJavaScript bool `json:",omitempty"`
	// SecretRef binds JavaScript authentication to an owner-managed secret.
	// Only the gateway resolves it into BearerToken in the runtime manager's copy.
	SecretRef string `json:",omitempty"`
	// Browser-managed configuration is encrypted at rest; never render these secrets.
	BearerToken string `json:",omitempty"`
	NoAuth      bool   `json:",omitempty"`
	PublicOnly  bool   `json:",omitempty"`
	// Relay connections are served by a paired local companion; see relay.go.
	Relay *RelayConfig `json:",omitempty"`
}

func (c Connection) bearerToken() string {
	if c.TokenEnv != "" {
		return os.Getenv(c.TokenEnv)
	}
	return c.BearerToken
}

// JavaScriptBinding pins the artifact and its current credential without exposing the credential.
func (c Connection) JavaScriptBinding() string {
	if c.JavaScript == nil {
		return ""
	}
	if c.SecretRef != "" {
		binding, _ := json.Marshal([]string{c.SecretRef, c.bearerToken()})
		return c.JavaScript.Binding(string(binding))
	}
	return c.JavaScript.Binding(c.bearerToken())
}

// OAuthConfig contains the pre-registered OAuth authorization-code endpoints.
type OAuthConfig struct {
	ClientID        string
	ClientSecretEnv string
	AuthURL         string
	TokenURL        string
	Scopes          []string
	ClientSecret    string           `json:",omitempty"`
	Resource        string           `json:",omitempty"`
	AuthStyle       oauth2.AuthStyle `json:",omitempty"`
}

// Store persists OAuth grants and the JavaScript HTTP journal. Grants are
// JSON-encoded and keyed by connection ID and credentialBinding; a missing
// grant is nil, nil.
type Store interface {
	LoadCredential(ctx context.Context, connection, binding string) ([]byte, error)
	// SaveCredential persists a refreshed grant before it is used.
	SaveCredential(ctx context.Context, connection, binding string, raw []byte) error
	// Reauthorize saves a grant a person just made, and invalidates queued
	// requests and standing approvals made under the old one.
	Reauthorize(ctx context.Context, connection, binding string, raw []byte) error
	BeginHTTPAttempt(ctx context.Context, operation string, request json.RawMessage) (int, error)
	CompleteHTTPAttempt(ctx context.Context, operation string, sequence int, response json.RawMessage) error
}

// Manager owns the configured upstream connections and transient OAuth state.
type Manager struct {
	baseURL string
	store   Store
	conns   map[string]*managedConnection
	connMu  sync.RWMutex
	states  map[string]pendingState
	stateMu sync.Mutex
	// relayMu guards pairings and every connection's socket. Never acquire
	// relayMu while holding connMu.
	relayMu  sync.Mutex
	pairings map[string]*relayPairing
}

type managedConnection struct {
	config Connection
	mu     sync.Mutex
	check  Health
	grant  uint64
	socket *relaySocket // The paired companion's live socket; guarded by Manager.relayMu.
}

type pendingState struct {
	// The exact connection instance that started the flow. A removed, replaced
	// or re-added connection with the same ID never accepts this state.
	connection *managedConnection
	verifier   string
	expires    time.Time
}

// New validates configuration and creates a manager for explicit connections.
func New(baseURL string, connections []Connection, store Store) (*Manager, error) {
	base, err := validatedURL(baseURL)
	if err != nil {
		return nil, fmt.Errorf("base URL: %w", err)
	}
	m := &Manager{baseURL: strings.TrimRight(base.String(), "/"), store: store, conns: make(map[string]*managedConnection, 2), states: make(map[string]pendingState), pairings: map[string]*relayPairing{}}
	seen := make(map[string]bool, len(connections))
	for _, c := range connections {
		if c.ID == "" || strings.Trim(c.ID, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" {
			return nil, fmt.Errorf("connection ID must contain only letters, digits, underscores or hyphens")
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("duplicate connection ID %q", c.ID)
		}
		seen[c.ID] = true
		if c.ManagedJavaScript && (c.JavaScript == nil || c.JavaScript.SourceFile != "" || c.JavaScript.Generation == "" || c.TokenEnv != "") {
			return nil, errors.New("invalid managed JavaScript installation")
		}
		if c.JavaScript != nil {
			if store == nil {
				return nil, fmt.Errorf("connection %q JavaScript requires a store for its HTTP journal", c.ID)
			}
			credential := (c.TokenEnv == "") != (c.BearerToken == "")
			if c.SecretRef != "" {
				// A missing or blocked reference has an empty resolved credential;
				// retain its metadata for management but fail before execution.
				credential = c.TokenEnv == "" && len(c.SecretRef) <= 60 && strings.Trim(c.SecretRef, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == ""
			}
			if c.Browser || c.URL != "" || !credential || c.OAuth != nil || c.NoAuth || c.PublicOnly {
				return nil, errors.New("JavaScript connections require only JavaScript configuration and one bearer credential")
			}
			// Clone at the ownership boundary; no caller can mutate the installed artifact.
			b, err := json.Marshal(c.JavaScript)
			if err != nil {
				return nil, err
			}
			var definition jsintegration.Definition
			decoder := json.NewDecoder(bytes.NewReader(b))
			decoder.UseNumber() // Cloning must preserve the reviewed artifact's numeric bytes.
			if err := decoder.Decode(&definition); err != nil {
				return nil, err
			}
			if err := definition.Validate(); err != nil {
				return nil, err
			}
			if err := ValidatePublicURL(definition.Origin); err != nil {
				return nil, err
			}
			c.JavaScript = &definition
			m.conns[c.ID] = &managedConnection{config: c}
			continue
		}
		if c.SecretRef != "" {
			return nil, errors.New("secret references are only supported for JavaScript connections")
		}
		if c.Relay != nil {
			if c.Browser || c.URL != "" || c.TokenEnv != "" || c.BearerToken != "" || c.OAuth != nil || c.NoAuth || c.PublicOnly {
				return nil, fmt.Errorf("connection %q relay connections take no URL or credentials", c.ID)
			}
			if c.Relay.PublicKey != "" {
				if _, _, err := parseRelayKey(c.Relay.PublicKey); err != nil {
					return nil, fmt.Errorf("connection %q: %w", c.ID, err)
				}
			}
			m.conns[c.ID] = &managedConnection{config: c}
			continue
		}
		if c.Browser {
			return nil, fmt.Errorf("connection %q uses the removed native browser integration", c.ID)
		}
		if _, err := validatedURL(c.URL); err != nil {
			return nil, fmt.Errorf("connection %q URL: %w", c.ID, err)
		}
		methods := 0
		for _, enabled := range []bool{c.TokenEnv != "", c.BearerToken != "", c.OAuth != nil, c.NoAuth} {
			if enabled {
				methods++
			}
		}
		if methods != 1 {
			return nil, fmt.Errorf("connection %q must configure exactly one authentication method", c.ID)
		}
		if c.PublicOnly {
			if err := ValidatePublicURL(c.URL); err != nil {
				return nil, err
			}
		}
		if c.OAuth != nil {
			if store == nil {
				return nil, fmt.Errorf("connection %q OAuth requires a token store", c.ID)
			}
			if c.OAuth.ClientID == "" {
				return nil, fmt.Errorf("connection %q OAuth client ID is required", c.ID)
			}
			if _, err := validatedURL(c.OAuth.AuthURL); err != nil {
				return nil, fmt.Errorf("connection %q authorization URL: %w", c.ID, err)
			}
			if _, err := validatedURL(c.OAuth.TokenURL); err != nil {
				return nil, fmt.Errorf("connection %q token URL: %w", c.ID, err)
			}
			if c.PublicOnly {
				for _, raw := range []string{c.OAuth.AuthURL, c.OAuth.TokenURL} {
					if err := ValidatePublicURL(raw); err != nil {
						return nil, err
					}
				}
			}
		}
		m.conns[c.ID] = &managedConnection{config: c}
	}
	return m, nil
}

// Install publishes a validated manager's connections, preserving existing token locks.
// Call only after the new configuration has been durably saved.
// A relay connection that changed or disappeared, such as by revoking or
// replacing its key, loses its live socket.
func (m *Manager) Install(next *Manager) {
	m.connMu.Lock()
	for id, c := range next.conns {
		if old, ok := m.conns[id]; ok && reflect.DeepEqual(old.config, c.config) {
			next.conns[id] = old
		}
	}
	var replaced []*managedConnection
	for id, old := range m.conns {
		if next.conns[id] != old {
			replaced = append(replaced, old)
		}
	}
	m.conns = next.conns
	m.connMu.Unlock()
	m.relayMu.Lock()
	var sockets []*relaySocket
	for _, old := range replaced {
		if old.socket != nil {
			sockets = append(sockets, old.socket)
			old.socket = nil
		}
	}
	m.relayMu.Unlock()
	for _, s := range sockets {
		s.close(websocket.StatusPolicyViolation, "revoked")
	}
}

// Remove installs next, which must omit connection id, after commit durably
// deletes the connection's credentials. Holding the credential lock throughout
// means a concurrent refresh or OAuth callback either saves before commit
// deletes its token, or afterwards finds the connection gone and saves nothing.
func (m *Manager) Remove(id string, next *Manager, commit func() error) error {
	if c, ok := m.connection(id); ok {
		c.mu.Lock()
		defer c.mu.Unlock()
	}
	if err := commit(); err != nil {
		return err
	}
	m.Install(next)
	m.stateMu.Lock()
	for key, pending := range m.states {
		if pending.connection.config.ID == id {
			delete(m.states, key)
		}
	}
	m.stateMu.Unlock()
	return nil
}

func (m *Manager) connection(id string) (*managedConnection, bool) {
	m.connMu.RLock()
	defer m.connMu.RUnlock()
	c, ok := m.conns[id]
	return c, ok
}

// ListTools initializes a fresh MCP session and returns all pages of tools.
func (m *Manager) ListTools(ctx context.Context, connection string) ([]*mcp.Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	c, ok := m.connection(connection)
	if !ok {
		return nil, errors.New("unknown connection")
	}
	if c.config.JavaScript != nil {
		tools := make([]*mcp.Tool, 0, len(c.config.JavaScript.Tools))
		for _, t := range c.config.JavaScript.Tools {
			tools = append(tools, &mcp.Tool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema, OutputSchema: t.OutputSchema})
		}
		return tools, nil
	}
	c.mu.Lock()
	grant := c.grant
	c.mu.Unlock()
	var tools []*mcp.Tool
	err := m.withSession(ctx, connection, func(session *mcp.ClientSession) error {
		cursor := ""
		seen := map[string]bool{}
		bytes := 0
		for {
			result, err := session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
			if err != nil {
				return err
			}
			raw, err := json.Marshal(result.Tools)
			if err != nil {
				return err
			}
			bytes += len(raw) + len(result.NextCursor)
			if bytes > 2<<20 {
				return errors.New("tool catalogue exceeds 2 MiB")
			}
			tools = append(tools, result.Tools...)
			if len(tools) > 500 {
				return errors.New("server returned more than 500 tools")
			}
			if result.NextCursor == "" {
				return nil
			}
			cursor = result.NextCursor
			if seen[cursor] || len(seen) >= 50 {
				return errors.New("invalid or excessive tool pagination")
			}
			seen[cursor] = true
		}
	})
	c.mu.Lock()
	if c.grant == grant {
		c.check = Health{Status: "Healthy", Detail: "MCP initialization and tool listing succeeded. No tools were executed.", CheckedAt: time.Now().UTC()}
		if err != nil {
			c.check.Status, c.check.Detail = "Test failed", "Could not initialize MCP or list tools. Check the provider and try again."
			var f *Failure
			if errors.As(err, &f) && (f.HTTPStatus == 401 || f.HTTPStatus == 403) {
				c.check.Detail = "Provider rejected access. Check permissions and credentials; reconnect OAuth if authorization was revoked."
			}
		}
	}
	c.mu.Unlock()
	return tools, err
}

// Call initializes a fresh MCP session and invokes one tool exactly once.
func (m *Manager) Call(ctx context.Context, connection, tool string, args map[string]any) (*mcp.CallToolResult, error) {
	if c, ok := m.connection(connection); ok && c.config.JavaScript != nil {
		return m.callJavaScript(ctx, c, tool, args)
	}
	var result *mcp.CallToolResult
	err := m.withSession(ctx, connection, func(session *mcp.ClientSession) error {
		var err error
		result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		return err
	})
	return result, err
}

func (m *Manager) withSession(ctx context.Context, id string, fn func(*mcp.ClientSession) error) error {
	c, ok := m.connection(id)
	if !ok {
		return failure("credentials", fmt.Errorf("unknown connection %q", id), 0)
	}
	if c.config.Relay != nil {
		return m.withRelaySession(ctx, c, fn)
	}
	httpClient, err := m.httpClient(ctx, c)
	if err != nil {
		return failure("credentials", err, 0)
	}
	observed := &statusTransport{base: httpClient.Transport}
	httpClient.Transport = observed
	transport := &mcp.StreamableClientTransport{Endpoint: c.config.URL, HTTPClient: httpClient, MaxRetries: -1, DisableStandaloneSSE: true}
	client := mcp.NewClient(&mcp.Implementation{Name: "amp-mcp-gateway", Version: "1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		return observed.failure("connect", err)
	}
	defer session.Close()
	observed.reset()
	if err := fn(session); err != nil {
		return observed.failure("request", err)
	}
	return nil
}

func (m *Manager) httpClient(ctx context.Context, c *managedConnection) (*http.Client, error) {
	base := &http.Client{Timeout: requestTimeout, CheckRedirect: rejectRedirect}
	transport := http.DefaultTransport
	if c.config.PublicOnly {
		transport = publicTransport
	}
	base.Transport = transport
	if c.config.NoAuth {
		return base, nil
	}
	if c.config.TokenEnv != "" || c.config.BearerToken != "" {
		token := c.config.bearerToken()
		if token == "" {
			return nil, fmt.Errorf("connection %q bearer token environment variable is empty", c.config.ID)
		}
		base.Transport = bearerTransport{token: token, base: transport}
		return base, nil
	}
	token, err := m.loadToken(ctx, c)
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, fmt.Errorf("connection %q is not authorized", c.config.ID)
	}
	source := &persistingTokenSource{manager: m, connection: c, ctx: ctx}
	base.Transport = &oauth2.Transport{Source: source, Base: transport}
	return base, nil
}

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (t bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header = req.Header.Clone()
	clone.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(clone)
}

func (m *Manager) loadToken(ctx context.Context, c *managedConnection) (*credentials, error) {
	raw, err := m.store.LoadCredential(ctx, c.config.ID, credentialBinding(c.config))
	if err != nil {
		return nil, fmt.Errorf("load OAuth token: %w", err)
	}
	if raw == nil {
		return nil, nil
	}
	var token credentials
	if err := json.Unmarshal(raw, &token); err != nil {
		return nil, fmt.Errorf("decode OAuth token: %w", err)
	}
	return &token, nil
}

type persistingTokenSource struct {
	manager    *Manager
	connection *managedConnection
	ctx        context.Context
}

func (s *persistingTokenSource) Token() (*oauth2.Token, error) {
	return s.manager.refresh(s.ctx, s.connection, false)
}

// credentialBinding identifies the OAuth configuration a grant was made under.
func credentialBinding(c Connection) string {
	// Only OAuth connections have stored grants. Keep this encoding independent of
	// Connection and OAuthConfig so unrelated fields cannot invalidate credentials.
	// Changing this binding requires reconnecting; old keys are not searched.
	o := c.OAuth
	binding := struct {
		ID, URL, Account                             string
		PublicOnly                                   bool
		ClientID, ClientSecretEnv, AuthURL, TokenURL string
		Scopes                                       []string
		ClientSecret, Resource                       string
		AuthStyle                                    oauth2.AuthStyle
	}{
		ID: c.ID, URL: c.URL, Account: c.Account, PublicOnly: c.PublicOnly,
		ClientID: o.ClientID, ClientSecretEnv: o.ClientSecretEnv,
		AuthURL: o.AuthURL, TokenURL: o.TokenURL, Scopes: o.Scopes,
		ClientSecret: o.ClientSecret, Resource: o.Resource, AuthStyle: o.AuthStyle,
	}
	raw, _ := json.Marshal(binding)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func rejectRedirect(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }

func validatedURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("must be an absolute HTTP(S) URL without userinfo")
	}
	if u.Scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return nil, errors.New("HTTP is allowed only for loopback URLs")
		}
	}
	return u, nil
}

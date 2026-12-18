// Package gateway provides the policy-controlled MCP endpoint and approval UI.
package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"ampcode.com/lox/amp-mcp-gateway/internal/browserauth"
	"ampcode.com/lox/amp-mcp-gateway/internal/fly"
	"ampcode.com/lox/amp-mcp-gateway/internal/jsintegration"
	"ampcode.com/lox/amp-mcp-gateway/internal/policy"
	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"ampcode.com/lox/amp-mcp-gateway/internal/upstream"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Tool pins a reviewed definition. An empty Policy inherits its connection default.
type Tool struct {
	ID, Connection, Name, Description, Policy string
	InputSchema                               map[string]any
	// Artifact pins a reviewed JavaScript bundle, capabilities and credential generation.
	Artifact string `json:",omitempty"`
}

// Config holds non-secret configuration. Secrets are supplied by environment variables.
type Config struct {
	Listen string
	Settings
	Database    string
	AmpUserID   string
	AccountPage bool                 `json:"-"`
	Demo        bool                 `json:"-"`
	DemoServer  string               `json:"-"`
	DemoOAuth   *upstream.Connection `json:"-"`
	Catalogue
}

// Settings are deployment-wide: every account on one host shares them, while
// identity, storage and the Catalogue belong to one account.
type Settings struct {
	BaseURL string
	// PendingApprovalMinutes is how long a submitted operation may wait for
	// approval and dispatch; zero means 24 hours.
	PendingApprovalMinutes int `json:",omitempty"`
}

const (
	defaultApprovalLifetime = 24 * time.Hour
	maxApprovalLifetime     = 7 * 24 * time.Hour
)

func (cfg Config) approvalLifetime() time.Duration {
	if cfg.PendingApprovalMinutes > 0 {
		return time.Duration(cfg.PendingApprovalMinutes) * time.Minute
	}
	return defaultApprovalLifetime
}

// Backend is the upstream transport boundary.
type Backend interface {
	Call(context.Context, string, string, map[string]any) (*mcp.CallToolResult, error)
}

// Gateway owns validated tools and execution policy.
type Gateway struct {
	// AmpNames optionally labels verified project and thread IDs on browser
	// pages. Set before serving.
	AmpNames             func(ctx context.Context, projects, threads []string) browserauth.AmpNames
	ReviewsOrigin        string       // Optional destination for legacy review bookmarks.
	mu                   sync.RWMutex // catalogue publication, submission and discovery snapshots
	cfg                  Config
	store                *store.Store
	backend              Backend
	upstream             *upstream.Manager // set by UI, the only way to reach its handlers
	tools                map[string]Tool
	schemas              map[string]*jsonschema.Schema
	bindings             map[string]string
	drafts               map[string]toolDraft
	proposals            map[string]policyProposal
	integrationProposals map[string]integrationProposal
	policyClient         policy.Client
	watchReady           chan struct{}
	watchTransport       http.RoundTripper
	pushReady            chan struct{}
	phoneMu              sync.Mutex
	phone                *phoneDevice
	pairing              *phonePair
	challenges           map[string]time.Time
	apns                 *apnsSender
}

// New validates and compiles the pinned tool catalogue.
func New(cfg Config, s *store.Store, b Backend) (*Gateway, error) {
	if cfg.AmpUserID == "" {
		return nil, errors.New("AmpUserID is required")
	}
	if cfg.PendingApprovalMinutes < 0 || time.Duration(cfg.PendingApprovalMinutes)*time.Minute > maxApprovalLifetime {
		return nil, errors.New("PendingApprovalMinutes must be between 0 (24 hours) and 10080 (7 days)")
	}
	c, err := compile(cfg)
	if err != nil {
		return nil, err
	}
	g := &Gateway{cfg: c.cfg, store: s, backend: b, tools: c.tools, schemas: c.schemas, bindings: c.bindings}
	g.policyClient = policy.Client{Key: os.Getenv("TYPESAFE_API_KEY")}
	g.watchReady = make(chan struct{}, 1)
	g.pushReady = make(chan struct{}, 1)
	if err := g.initPhone(); err != nil {
		return nil, err
	}
	return g, nil
}

// compiled is a validated catalogue: the configuration with generated
// integration tools, and the active tools with effective policies, schemas and
// binding digests.
type compiled struct {
	cfg      Config
	tools    map[string]Tool
	schemas  map[string]*jsonschema.Schema
	bindings map[string]string
}

// compile validates cfg's catalogue. Its errors are safe to show the owner.
func compile(cfg Config) (compiled, error) {
	for _, connection := range cfg.Connections {
		if connection.SecretRef != "" && (connection.JavaScript == nil || !connection.ManagedJavaScript || !connectionID.MatchString(connection.SecretRef) || connection.BearerToken != "" || connection.TokenEnv != "") {
			return compiled{}, errors.New("secret references require an owner-uploaded JavaScript installation without a separate credential")
		}
	}
	cfg.Integrations = slices.Clone(cfg.Integrations)
	cfg.Tools = slices.Clone(cfg.Tools)
	cfg.ToolDefaults = maps.Clone(cfg.ToolDefaults)
	integrations := make(map[string]Integration, len(cfg.Integrations))
	for i, integration := range cfg.Integrations {
		if !connectionID.MatchString(integration.ID) {
			return compiled{}, errors.New("invalid integration ID")
		}
		if integration.Provider != "fly" && integration.Provider != secretProvider {
			return compiled{}, errors.New("unsupported integration configuration")
		}
		if integration.Provider == "fly" && integration.ID != flyIntegrationID {
			return compiled{}, errors.New("invalid Fly.io integration ID")
		}
		if integration.Provider == secretProvider && integration.ID == flyIntegrationID {
			return compiled{}, errors.New("reserved secret ID")
		}
		if _, exists := integrations[integration.ID]; exists {
			return compiled{}, errors.New("duplicate integration ID")
		}
		for _, connection := range cfg.Connections {
			if connection.ID == integration.ID {
				return compiled{}, errors.New("connection and integration IDs must be unique")
			}
		}
		if integration.Provider == "fly" {
			if err := fly.ValidateToken(integration.Credential); err != nil {
				return compiled{}, errors.New("invalid Fly.io integration credential")
			}
		} else if integration.Credential == "" || len(integration.Credential) > maxSecretBytes || integration.Account == "" || len(integration.Account) > 200 {
			return compiled{}, errors.New("invalid secret integration")
		}
		if integration.Policy == "" {
			integration.Policy = cfg.defaultPolicy(integration.ID)
		}
		if !validPolicy(integration.Policy) {
			return compiled{}, errors.New("invalid integration policy")
		}
		cfg.Integrations[i] = integration
		integrations[integration.ID] = integration
	}
	if cfg.ToolDefaults == nil {
		cfg.ToolDefaults = map[string]string{}
	}
	for _, integration := range cfg.Integrations {
		generated := integrationTool(integration, "")
		cfg.Tools = slices.DeleteFunc(cfg.Tools, func(tool Tool) bool {
			return tool.ID == generated.ID && tool.Connection == generated.Connection && tool.Name == generated.Name
		})
		cfg.ToolDefaults[integration.ID] = integration.Policy
		cfg.Tools = append(cfg.Tools, generated)
	}
	g := compiled{tools: map[string]Tool{}, schemas: map[string]*jsonschema.Schema{}, bindings: map[string]string{}}
	for _, policy := range cfg.ToolDefaults {
		if !validPolicy(policy) {
			return compiled{}, errors.New("invalid connection default")
		}
	}
	for _, t := range cfg.Tools {
		if t.ID == "" || t.Name == "" || t.InputSchema == nil {
			return compiled{}, errors.New("tool ID, name and input schema required")
		}
		if _, ok := g.tools[t.ID]; ok {
			return compiled{}, errors.New("duplicate tool ID")
		}
		t.Policy = cfg.effectivePolicy(t)
		if !validPolicy(t.Policy) {
			return compiled{}, fmt.Errorf("invalid policy for %s", t.ID)
		}
		var connection *upstream.Connection
		for _, c := range cfg.Connections {
			if c.ID == t.Connection {
				connection = &c
				break
			}
		}
		integration, native := integrations[t.Connection]
		if connection == nil && !native {
			return compiled{}, fmt.Errorf("unknown connection for %s", t.ID)
		}
		if native {
			generated := integrationTool(integration, t.Policy)
			if t.ID != generated.ID || t.Name != generated.Name {
				return compiled{}, errors.New("invalid native integration tool")
			}
		}
		if connection != nil && connection.JavaScript != nil {
			resolved := cfg.resolveJavaScriptSecret(*connection)
			if t.Artifact != resolved.JavaScriptBinding() || (connection.SecretRef != "" && resolved.BearerToken == "") {
				continue
			} // Candidate code is unavailable until its metadata and credential are reviewed.
		}
		schema, err := jsintegration.CompileLocalSchema(t.InputSchema)
		if err != nil {
			// Compiler detail can echo untrusted upstream $ref values, so name
			// only the tool.
			return compiled{}, fmt.Errorf("invalid input schema for %s; schemas must be valid and self-contained", t.ID)
		}
		g.schemas[t.ID] = schema
		g.tools[t.ID] = t
		if native {
			g.bindings[t.ID] = digest([]any{t, integration, cfg.AmpUserID})
		} else {
			g.bindings[t.ID] = digest([]any{t, connection, cfg.privateConnection(t.Connection), cfg.AmpUserID, os.Getenv(connection.TokenEnv)})
		}
	}
	g.cfg = cfg
	return g, nil
}

func digest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (g *Gateway) binding(tool Tool) string {
	return g.bindingWith(tool, g.javascriptArtifact(tool.Connection))
}

func (g *Gateway) bindingWith(tool Tool, binding string) string {
	if binding == "" {
		return g.bindings[tool.ID]
	}
	return g.bindings[tool.ID] + ":" + binding
}

func (g *Gateway) connectionBinding(connection string) string {
	return g.connectionBindingWith(connection, g.javascriptArtifact(connection))
}

func (g *Gateway) connectionBindingWith(connection, binding string) string {
	// Reuse the tool bindings, which already cover schema, policy, account,
	// credentials and owner configuration. Adding or changing a tool changes
	// the connection-wide authority, including across a restart.
	bindings := map[string]string{}
	for id, tool := range g.tools {
		if tool.Connection == connection {
			bindings[id] = g.bindings[id]
		}
	}
	// The empty element held a shared browser tab's binding before the native
	// Chrome integration was removed. Keeping it keeps saved approvals valid;
	// JavaScript connections place their live artifact binding here.
	return digest([]any{bindings, binding})
}

type findInput struct {
	Query string `json:"query"`
}
type callInput struct {
	RequestID string `json:"request_id" jsonschema:"Unique idempotency key. Reuse only for the exact same request."`
	Calls     []struct {
		ToolID    string         `json:"tool_id"`
		Arguments map[string]any `json:"arguments"`
	} `json:"calls" jsonschema:"Exactly one call is supported in this first version."`
	ModelReported string `json:"model_reported,omitempty" jsonschema:"Optional unverified model label. Never used for authorization."`
	Urgency       string `json:"urgency,omitempty" jsonschema:"Default normal. Use time_sensitive only when the user explicitly asks for immediate action, an incident is active, or a deadline is close. Waiting for approval alone does not qualify."`
	UrgencyReason string `json:"urgency_reason,omitempty" jsonschema:"Only for time_sensitive: explain why action is needed now in 1–200 characters. Required for that mode."`
}
type getInput struct {
	ID string `json:"id"`
}
type operationResult struct {
	ID          string          `json:"id"`
	Status      string          `json:"status"`
	ApprovalURL string          `json:"approval_url"`
	Result      json.RawMessage `json:"result,omitempty"`
}

func (g *Gateway) result(o store.Operation) operationResult {
	return operationResult{ID: o.ID, Status: o.Status, ApprovalURL: g.cfg.BaseURL + "/operations/" + o.ID, Result: o.Result}
}

func (g *Gateway) resultWithContent(o store.Operation) (*mcp.CallToolResult, operationResult) {
	out := g.result(o)
	if len(o.Result) == 0 {
		return nil, out
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(o.Result, &stored); err != nil {
		return nil, out
	}
	var content []json.RawMessage
	if err := json.Unmarshal(stored["content"], &content); err != nil {
		return nil, out
	}
	retained := make([]json.RawMessage, 0, len(content))
	hasImage := false
	for _, block := range content {
		var kind struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(block, &kind) == nil && kind.Type == "image" {
			hasImage = true
			continue
		}
		retained = append(retained, block)
	}
	if !hasImage {
		return nil, out
	}
	var upstreamResult mcp.CallToolResult
	if err := json.Unmarshal(o.Result, &upstreamResult); err != nil {
		return nil, out
	}
	promoted := make([]mcp.Content, 0, len(upstreamResult.Content))
	for _, block := range upstreamResult.Content {
		if _, ok := block.(*mcp.ImageContent); ok {
			promoted = append(promoted, block)
		}
	}
	retainedContent, err := json.Marshal(retained)
	if err != nil {
		return nil, out
	}
	stored["content"] = retainedContent
	out.Result, err = json.Marshal(stored)
	if err != nil {
		return nil, g.result(o)
	}
	return &mcp.CallToolResult{Content: promoted}, out
}

func (g *Gateway) mcpHandler() http.Handler {
	capabilities := &mcp.ServerCapabilities{Resources: &mcp.ResourceCapabilities{}}
	capabilities.AddExtension(skillsExtension, nil)
	s := mcp.NewServer(&mcp.Implementation{Name: "amp-mcp-gateway", Version: "0.1.0"}, &mcp.ServerOptions{Capabilities: capabilities})
	g.registerSkills(s)
	mcp.AddTool(s, &mcp.Tool{Name: "propose_integration", Description: "Propose a JavaScript API integration for owner browser review. Submit bundle (ID, optional Account, Origin, optional Auth, Source, Tools) and secret_ref (stored secret ID or unique display name), never a credential value. Returns review_url and expires_at; does not install or run code. An existing owner-managed ID proposes replacement, pinned to current configuration. Owner installation is followed by Tools & permissions review before calls are possible. Proposals expire after 24 hours or on any configuration change or restart."}, func(ctx context.Context, r *mcp.CallToolRequest, in integrationInput) (*mcp.CallToolResult, any, error) {
		decoder := json.NewDecoder(bytes.NewReader(r.Params.Arguments))
		decoder.UseNumber()
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&in); err != nil {
			return nil, nil, errors.New("invalid proposal; use only bundle and secret_ref, with no paths, credentials, generation or policy fields")
		}
		out, err := g.proposeIntegration(ctx, in)
		return nil, out, err
	})
	mcp.AddTool(s, &mcp.Tool{Name: "propose_policy_changes", Description: "Prepare an immutable batch of provider privacy, default policy, and tool exception changes for human browser review. Providers include remote MCP connections and native integrations. Never applies policies. Use exact saved tool IDs; omitted settings stay unchanged. Policies: allow, require_approval, deny; tool exceptions also accept inherit. Set private to restrict a remote connection to the owner's private, non-multiplayer Amp threads. Review expires after 24 hours."}, func(ctx context.Context, r *mcp.CallToolRequest, in policyInput) (*mcp.CallToolResult, any, error) {
		out, err := g.proposePolicies(ctx, in)
		return nil, out, err
	})
	mcp.AddTool(s, &mcp.Tool{Name: "find_tools", Description: "Search the permitted pinned tool catalogue. Every query term must match. Returns schemas and approval policies."}, func(ctx context.Context, r *mcp.CallToolRequest, in findInput) (*mcp.CallToolResult, any, error) {
		words, err := searchTerms(in.Query)
		if err != nil {
			return nil, nil, err
		}
		identity, err := g.agent(ctx)
		if err != nil {
			return nil, nil, err
		}
		g.mu.RLock()
		defer g.mu.RUnlock()
		out := []Tool{}
		for _, t := range g.tools {
			if t.Policy == "deny" || g.cfg.disabledConnection(t.Connection) || !identity.allows(g.cfg.privateConnection(t.Connection)) || t.Artifact != g.javascriptArtifact(t.Connection) {
				continue
			}
			hay := strings.ToLower(t.ID + " " + t.Description)
			match := true
			for _, w := range words {
				if !strings.Contains(hay, w) {
					match = false
					break
				}
			}
			if match {
				out = append(out, t)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return nil, map[string]any{"tools": out}, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "call_tools", Description: "Submit exactly one operation. Never resubmit with a new request_id after an ambiguous response. For pending approval use plugins.gateway_review_operation if available and follow next. Otherwise link approval_url, ask for a reply after deciding and end your turn. On notification or reply read get_operation with the same ID. Check redeem_by before redeeming credentials."}, func(ctx context.Context, r *mcp.CallToolRequest, in callInput) (*mcp.CallToolResult, any, error) {
		// The SDK's generic decoding uses float64. Decode the original request
		// again so exact approvals and upstream calls retain JSON number precision.
		decoder := json.NewDecoder(bytes.NewReader(r.Params.Arguments))
		decoder.UseNumber()
		if err := decoder.Decode(&in); err != nil {
			return nil, nil, err
		}
		o, err := g.submit(ctx, in)
		if err != nil {
			return nil, nil, err
		}
		return nil, g.result(o), nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "get_operation", Description: "Read durable status and upstream result by operation ID. Unknown means do not automatically retry."}, func(ctx context.Context, r *mcp.CallToolRequest, in getInput) (*mcp.CallToolResult, any, error) {
		o, err := g.getOperation(ctx, in.ID)
		if err != nil {
			return nil, nil, errors.New("operation unavailable")
		}
		result, out := g.resultWithContent(o)
		return result, out, nil
	})
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 1 << 20})
}

var requestID = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,100}$`)

func (g *Gateway) submit(ctx context.Context, in callInput) (store.Operation, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	identity, err := g.agent(ctx)
	if err != nil {
		return store.Operation{}, err
	}
	if !requestID.MatchString(in.RequestID) || len(in.Calls) != 1 || len(in.ModelReported) > 200 {
		return store.Operation{}, errors.New("supply an 8–100 character request_id and exactly one call")
	}
	switch in.Urgency {
	case "", "normal":
		if in.UrgencyReason != "" {
			return store.Operation{}, errors.New("urgency_reason requires time_sensitive urgency")
		}
	case "time_sensitive":
		if strings.TrimSpace(in.UrgencyReason) == "" || utf8.RuneCountInString(in.UrgencyReason) > 200 {
			return store.Operation{}, errors.New("supply a nonblank urgency_reason of at most 200 characters")
		}
	default:
		return store.Operation{}, errors.New("urgency must be normal or time_sensitive")
	}
	c := in.Calls[0]
	t, ok := g.tools[c.ToolID]
	if !ok || t.Artifact != g.javascriptArtifact(t.Connection) {
		return store.Operation{}, errors.New("unknown tool")
	}
	if !identity.allows(g.cfg.privateConnection(t.Connection)) {
		return store.Operation{}, errors.New("unknown tool")
	}
	if g.cfg.disabledConnection(t.Connection) {
		return store.Operation{}, errors.New("tool unavailable: the owner disabled its connection")
	}
	if c.Arguments == nil {
		c.Arguments = map[string]any{}
	}
	if err := g.schemas[t.ID].Validate(c.Arguments); err != nil {
		return store.Operation{}, errors.New("arguments do not match pinned tool schema")
	}
	status := store.OperationReady
	if t.Policy == "require_approval" {
		status = store.OperationPending
	}
	if t.Policy == "deny" {
		status = store.OperationDenied
	}
	account := ""
	for _, conn := range g.cfg.Connections {
		if conn.ID == t.Connection {
			account = conn.Account
		}
	}
	for _, integration := range g.cfg.Integrations {
		if integration.ID == t.Connection {
			account = integration.Account
		}
	}
	now := time.Now()
	o := store.Operation{ID: in.RequestID, Tool: t.ID, Connection: t.Connection, Account: account, Model: in.ModelReported, Arguments: c.Arguments, Binding: g.binding(t), ConnectionBinding: g.connectionBinding(t.Connection), Private: g.cfg.privateConnection(t.Connection), Status: status, Created: now.Unix(), Expires: now.Add(g.cfg.approvalLifetime()).Unix()}
	o.AmpSubject, o.AmpUserID = identity.Subject, identity.UserID
	o.AmpWorkspaceID, o.AmpProjectID, o.AmpThreadID = identity.WorkspaceID, identity.ProjectID, identity.ThreadID
	o.AmpThreadVisibility, o.AmpThreadContext = identity.ThreadVisibility, identity.hasThreadContext()
	if identity.ThreadMultiplayer != nil {
		o.AmpThreadMultiplayer = *identity.ThreadMultiplayer
	}
	if identity.ThreadNonOwnerCanInfluence != nil {
		o.AmpThreadNonOwnerCanInfluence = *identity.ThreadNonOwnerCanInfluence
	}
	fields := []any{o.Tool, o.Arguments, o.Binding, o.Model, o.AmpSubject, o.AmpUserID, o.AmpWorkspaceID, o.AmpProjectID, o.AmpThreadID}
	if in.UrgencyReason != "" {
		o.UrgencyReason = in.UrgencyReason
		fields = append(fields, o.UrgencyReason)
	}
	o.Digest = digest(fields)
	stored, err := g.store.Submit(ctx, o)
	if err != nil {
		return stored, err
	}
	// An idempotent retry can return an operation made private after its original
	// submission, even when the connection is no longer private.
	if stored.Private && !identity.privateThread() {
		return store.Operation{}, errors.New("unknown tool")
	}
	return stored, nil
}

func (g *Gateway) getOperation(ctx context.Context, id string) (store.Operation, error) {
	identity, err := g.agent(ctx)
	if err != nil {
		return store.Operation{}, err
	}
	o, err := g.store.Get(ctx, id)
	if err != nil {
		return store.Operation{}, err
	}
	g.mu.RLock()
	private := o.Private || g.cfg.privateConnection(o.Connection)
	g.mu.RUnlock()
	if private && !identity.privateThread() {
		return store.Operation{}, errors.New("private operation unavailable in this Amp thread")
	}
	return o, nil
}

// boundTool returns o's tool and JavaScript artifact binding, and whether o
// still matches the live catalogue, policy and connection configuration it was
// submitted under. Callers hold g.mu.
func (g *Gateway) boundTool(o store.Operation) (Tool, string, bool) {
	t, ok := g.tools[o.Tool]
	// A binary without disabled connections can queue calls during a rollback.
	ok = ok && !g.cfg.disabledConnection(t.Connection)
	expectedBinding := ""
	valid := false
	_, native := g.integration(t.Connection)
	if ok && t.Policy != "deny" && !native && t.Artifact == g.javascriptArtifact(t.Connection) {
		expectedBinding = g.javascriptArtifact(t.Connection)
		valid = g.bindingWith(t, expectedBinding) == o.Binding
	} else if ok && t.Policy != "deny" && native {
		valid = g.bindingWith(t, "") == o.Binding
	}
	if valid && o.ConnectionBinding != "" {
		valid = g.connectionBindingWith(t.Connection, expectedBinding) == o.ConnectionBinding
	}
	return t, expectedBinding, valid
}

// currentOperation reports whether o could still dispatch. Callers hold g.mu.
func (g *Gateway) currentOperation(o store.Operation) bool {
	_, _, ok := g.boundTool(o)
	return ok
}

// Run executes persisted requests serially until ctx is cancelled. It never retries dispatch.
func (g *Gateway) Run(ctx context.Context) error {
	watchCtx, cancel := context.WithCancel(ctx)
	var watches sync.WaitGroup
	watches.Go(func() { g.deliverWatches(watchCtx) })
	if g.apns != nil {
		watches.Go(func() { g.deliverPush(watchCtx) })
	}
	defer func() { cancel(); watches.Wait() }()
	timer := time.NewTimer(0) // Drain persisted ready work on startup.
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-g.store.Ready():
			timer.Reset(0)
		case <-timer.C:
			// Retain expiration/recovery checks without polling idle accounts at 5 Hz.
			timer.Reset(time.Minute)
			o, err := g.store.Claim(ctx)
			g.signalWatches() // Previous completion, recovery or expiration during Claim.
			g.signalPush()
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("claim operation: %w", err)
			}
			timer.Reset(0) // Continue draining after this operation, including denials.
			g.mu.RLock()
			t, expectedBinding, valid := g.boundTool(o)
			integration, native := g.integration(t.Connection)
			g.mu.RUnlock()
			if !valid {
				if err := g.store.Finish(ctx, o, store.OperationDenied, nil); err != nil {
					return err
				}
				continue
			}
			callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			var result *mcp.CallToolResult
			var callErr error
			if native {
				result, callErr = g.callIntegration(operationContext{Context: callCtx, Operation: o}, integration, t.Name, o.Arguments)
			} else {
				result, callErr = g.backend.Call(upstream.WithOperation(callCtx, o.ID, expectedBinding), t.Connection, t.Name, o.Arguments)
			}
			cancel()
			status := store.OperationSucceeded
			var raw json.RawMessage
			if callErr != nil {
				status = store.OperationUnknown
				var diagnostic *upstream.Failure
				errors.As(callErr, &diagnostic)
				raw, err = json.Marshal(struct {
					Message    string            `json:"message"`
					Diagnostic *upstream.Failure `json:"diagnostic,omitempty"`
				}{"No reliable upstream outcome. Inspect the upstream before retrying.", diagnostic})
				if err != nil {
					return err
				}
			} else {
				raw, err = json.Marshal(result)
				if err != nil {
					return err
				}
				if result.IsError {
					status = store.OperationFailed
				}
			}
			persistCtx, done := context.WithTimeout(context.Background(), 5*time.Second)
			err = g.store.Finish(persistCtx, o, status, raw)
			done()
			if err != nil {
				return fmt.Errorf("persist outcome: %w", err)
			}
		}
	}
}

// trustOptions are the receipt card's "Approve & trust" choices. Approve once
// covers only the request. Trusting the thread or project also saves a
// standing approval, until revoked, for every tool on the connection or (with
// the -tool variants) for this tool only.
var trustOptions = map[string]store.ApprovalOptions{
	"thread": {Breadth: "connection", Scope: "thread", Expiry: "never"}, "project": {Breadth: "connection", Scope: "project", Expiry: "never"},
	"thread-tool": {Breadth: "tool", Scope: "thread", Expiry: "never"}, "project-tool": {Breadth: "tool", Scope: "project", Expiry: "never"},
}

// UI returns the owner-authenticated server-rendered review and audit interface.
func (g *Gateway) UI(auth *browserauth.Auth, m *upstream.Manager) http.Handler {
	g.upstream = m
	mux := http.NewServeMux()
	mux.Handle("GET /assets/", http.FileServerFS(assets))
	mux.HandleFunc("GET /events", g.ledgerEvents)
	mux.HandleFunc("GET /notifications", g.notifications)
	g.iphoneRoutes(mux)
	g.upstream.Register(mux)
	g.registerConnections(mux)
	g.registerRelay(mux)
	g.registerIntegrations(mux)
	if g.ReviewsOrigin != "" {
		mux.HandleFunc("GET /integrations/reviews", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, g.ReviewsOrigin+r.URL.RequestURI(), http.StatusSeeOther)
		})
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/approvals", http.StatusSeeOther) })
	mux.HandleFunc("GET /audit", g.audit)
	if g.cfg.AccountPage {
		mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
			g.render(w, r, map[string]any{"Section": "account", "AmpID": g.cfg.AmpUserID})
		})
	}
	mux.HandleFunc("GET /operations", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("view") == "all" {
			http.Redirect(w, r, "/audit", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/approvals", http.StatusSeeOther)
	})
	for _, path := range []string{"/approvals", "/connections", "/integrations", "/approval-grants"} {
		mux.HandleFunc("GET "+path, g.dashboard)
	}
	mux.HandleFunc("GET /connections/{id}/settings", g.connectionSettings)
	mux.HandleFunc("GET /operations/{id}", g.operation)
	mux.HandleFunc("POST /operations/{id}/{decision}", func(w http.ResponseWriter, r *http.Request) {
		decision := r.PathValue("decision")
		if decision != "approve" && decision != "deny" {
			http.NotFound(w, r)
			return
		}
		id, trust, shown := r.PathValue("id"), "", ""
		if decision == "approve" {
			if parseForm(w, r, 4096) != nil {
				http.Error(w, "Invalid approval.", http.StatusBadRequest)
				return
			}
			trust = r.Form.Get("trust")
			shown = r.Form.Get("shown-" + trust)
			// A review page opened before this layout still sends its old scope
			// selectors, or omits how many pending requests the trust covered;
			// refuse it rather than save broader trust than it showed.
			if _, scoped := trustOptions[trust]; scoped && (r.Form.Has("arguments") || r.Form.Has("covers") || r.Form.Has("expiry") || shown == "") {
				http.Error(w, "This approval page is out of date. Reload it and review again.", http.StatusBadRequest)
				return
			}
		}
		err := g.decide(r.Context(), id, browserActor(r), decision == "approve", trust, shown)
		switch {
		case err == nil:
			http.Redirect(w, r, "/operations/"+url.PathEscape(id), http.StatusSeeOther)
		case errors.Is(err, store.ErrCoverageChanged):
			// Show a fresh card rather than a page whose reload resubmits.
			http.Redirect(w, r, "/operations/"+url.PathEscape(id)+"?coverage=changed", http.StatusSeeOther)
		case errors.Is(err, store.ErrNotPending):
			http.Error(w, "Operation expired or already decided.", http.StatusConflict)
		case errors.Is(err, store.ErrInvalidApproval):
			http.Error(w, "Invalid approval.", http.StatusBadRequest)
		default:
			http.Error(w, "Could not record the decision. Try again shortly.", http.StatusServiceUnavailable)
		}
	})
	mux.HandleFunc("POST /approvals/bulk", g.bulkDecide)
	mux.HandleFunc("POST /approval-grants/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		err := g.store.RevokeApprovalGrant(r.Context(), r.PathValue("id"), browserActor(r))
		if errors.Is(err, store.ErrGrantUnavailable) {
			http.Error(w, "Approval unavailable or already revoked.", http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, "Could not revoke the approval. Try again shortly.", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, "/approval-grants", 303)
	})
	// Every page shows owner data, so none may be cached.
	noStore := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
	return auth.Require(http.NewCrossOriginProtection().Handler(noStore))
}

// decide records the owner's decision on one request. trust is empty or
// "once" to approve only this request, or a trust option to also save
// standing approval, which the reviewer saw cover the pending requests that
// shown digests. Errors are the store's: ErrNotPending, ErrInvalidApproval,
// ErrCoverageChanged, or a storage failure.
func (g *Gateway) decide(ctx context.Context, id, actor string, approve bool, trust, shown string) error {
	defer g.signalPush()
	if !approve {
		defer g.signalWatches()
	}
	if !approve || trust == "" || trust == "once" {
		return g.store.Decide(ctx, id, actor, approve)
	}
	options, ok := trustOptions[trust]
	if !ok {
		return store.ErrInvalidApproval
	}
	// Approving the other pending requests the new trust covers uses the
	// worker's dispatch check, so changed or blocked tools stay pending.
	g.mu.RLock()
	defer g.mu.RUnlock()
	_, err := g.store.ApproveWithOptions(ctx, id, actor, options, g.currentOperation, shown)
	return err
}

// bulkDecide approves once or denies each selected request through the same
// store decision as its own review card. Requests decided elsewhere or expired
// in the meantime are skipped and counted.
func (g *Gateway) bulkDecide(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(w, r, 64<<10); err != nil {
		http.Error(w, "Invalid selection.", http.StatusBadRequest)
		return
	}
	decision := r.PostForm.Get("decision")
	if decision != "approve" && decision != "deny" {
		http.Error(w, "Invalid decision.", http.StatusBadRequest)
		return
	}
	ids := slices.Compact(slices.Sorted(slices.Values(r.PostForm["id"])))
	if len(ids) == 0 || len(ids) > 100 {
		http.Error(w, "Select between 1 and 100 requests.", http.StatusBadRequest)
		return
	}
	actor := browserActor(r)
	count, skipped := 0, 0
	for _, id := range ids {
		err := g.decide(r.Context(), id, actor, decision == "approve", "", "")
		if errors.Is(err, store.ErrNotPending) {
			skipped++
			continue
		}
		if err != nil {
			http.Error(w, fmt.Sprintf("Recorded %d decisions, then could not record the rest. Reload to see which requests still need approval.", count), http.StatusServiceUnavailable)
			return
		}
		count++
	}
	decided := map[string]string{"approve": "approved", "deny": "denied"}[decision]
	http.Redirect(w, r, fmt.Sprintf("/approvals?decided=%s&count=%d&skipped=%d", decided, count, skipped), http.StatusSeeOther)
}

// threadGroup is the pending requests from one Amp thread, newest first.
type threadGroup struct {
	Thread, Project string
	Influenced      bool
	Operations      []store.OperationSummary
}

// threadGroups groups pending requests by thread, in order of each thread's
// newest request. Requests without a thread form one group.
func threadGroups(pending []store.OperationSummary) []threadGroup {
	var groups []threadGroup
	index := map[string]int{}
	for _, o := range pending {
		i, ok := index[o.AmpThreadID]
		if !ok {
			i, index[o.AmpThreadID] = len(groups), len(groups)
			groups = append(groups, threadGroup{Thread: o.AmpThreadID, Project: o.AmpProjectID})
		}
		groups[i].Influenced = groups[i].Influenced || o.Influenced
		groups[i].Operations = append(groups[i].Operations, o)
	}
	return groups
}

func (g *Gateway) dashboard(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"Section": strings.TrimPrefix(r.URL.Path, "/")}
	var err error
	switch r.URL.Path {
	case "/approvals":
		var pending []store.OperationSummary
		pending, err = g.store.ListStatus(r.Context(), store.OperationPending)
		data["Operations"], data["ThreadGroups"] = pending, threadGroups(pending)
		q := r.URL.Query()
		if decided := q.Get("decided"); decided == "approved" || decided == "denied" {
			count, _ := strconv.Atoi(q.Get("count"))
			skipped, _ := strconv.Atoi(q.Get("skipped"))
			data["Bulk"] = map[string]any{"Decided": decided, "Count": count, "Skipped": skipped}
		}
	case "/approval-grants":
		data["ApprovalGrants"], err = g.store.ApprovalGrants(r.Context())
	case "/connections":
		var rows []connectionRow
		rows, err = g.connectionRows(r.Context())
		data["Connections"], data["Summary"] = rows, summarizeConnections(rows)
	case "/integrations":
		g.mu.RLock()
		_, configured := g.integration(flyIntegrationID)
		data["FlyConfigured"] = configured
		g.mu.RUnlock()
	}
	if err != nil {
		http.Error(w, "page data unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path == "/approvals" {
		g.renderLive(w, r, "operations-list", data, true)
		return
	}
	g.render(w, r, data)
}
func (g *Gateway) operation(w http.ResponseWriter, r *http.Request) {
	o, err := g.store.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	args, _ := json.Marshal(o.Arguments)
	var result struct {
		Content    []json.RawMessage `json:"content"`
		Structured json.RawMessage   `json:"structuredContent"`
	}
	var blocks []string
	if json.Unmarshal(o.Result, &result) == nil {
		structured := prettyJSON(result.Structured)
		if len(result.Structured) > 0 {
			blocks = append(blocks, structured)
		}
		for _, raw := range result.Content {
			var block struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}
			if json.Unmarshal(raw, &block) == nil && block.Type == "text" {
				text := prettyJSON([]byte(block.Text))
				if len(result.Structured) == 0 || text != structured {
					blocks = append(blocks, text)
				}
			} else {
				blocks = append(blocks, prettyJSON(raw))
			}
		}
	}
	if len(blocks) == 0 && len(o.Result) > 0 {
		blocks = append(blocks, prettyJSON(o.Result))
	}
	name := strings.TrimPrefix(o.Tool, o.Connection+".")
	name = strings.ReplaceAll(name, "_", " ")
	events, err := g.store.OperationEvents(r.Context(), o.ID)
	if err != nil {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return
	}
	next := ""
	if o.Status != store.OperationPending {
		pending, err := g.store.ListStatus(r.Context(), store.OperationPending)
		if err != nil {
			http.Error(w, "ledger unavailable", http.StatusServiceUnavailable)
			return
		}
		if len(pending) > 0 {
			next = pending[0].ID
		}
	}
	data := map[string]any{"Operation": o, "Title": name, "ResultBlocks": blocks, "RawResult": prettyJSON(o.Result), "Arguments": prettyJSON(args), "Events": events, "Next": next}
	attempts, err := g.store.HTTPAttempts(r.Context(), o.ID)
	if err != nil {
		http.Error(w, "HTTP journal unavailable", http.StatusServiceUnavailable)
		return
	}
	if len(attempts) > 0 {
		encoded, _ := json.Marshal(attempts)
		data["HTTPAttempts"] = prettyJSON(encoded)
	}
	if o.Status == store.OperationPending {
		rows := make([][2]string, 0, len(o.Arguments))
		for _, key := range slices.Sorted(maps.Keys(o.Arguments)) {
			value, _ := json.Marshal(o.Arguments[key])
			rows = append(rows, [2]string{key, prettyJSON(value)})
		}
		data["ArgumentRows"] = rows
		data["ToolName"] = strings.TrimPrefix(o.Tool, o.Connection+".")
		data["Requested"] = time.Unix(o.Created, 0)
		data["ExpiresIn"] = remaining(time.Until(time.Unix(o.Expires, 0)))
		covers, digests := map[string]int{}, map[string]string{}
		g.mu.RLock()
		for trust, options := range trustOptions {
			// Options the request's identity cannot support are not offered. A
			// failed read sends no digest, so trusting from it is refused.
			if n, digest, err := g.store.PendingCoveredBy(r.Context(), o.ID, options, g.currentOperation); err == nil {
				covers[trust], digests[trust] = n, digest
			}
		}
		g.mu.RUnlock()
		data["TrustCovers"], data["TrustDigests"] = covers, digests
		data["CoverageChanged"] = r.URL.Query().Get("coverage") == "changed"
	}
	g.renderLive(w, r, "operation-status", data, false)
}

// remaining rounds up to whole minutes within the last hour and whole hours
// before it; an expired request shows nothing.
func remaining(d time.Duration) string {
	switch {
	case d <= 0:
		return ""
	case d <= time.Hour:
		return fmt.Sprintf("%d min", int(math.Ceil(d.Minutes())))
	default:
		return fmt.Sprintf("%d h", int(math.Ceil(d.Hours())))
	}
}

// renderLive answers a live update, which htmx marks with HX-Request, with
// only fragment, and any other request with the whole page. Only a fragment
// that shows Amp project and thread names waits for Amp to look them up.
func (g *Gateway) renderLive(w http.ResponseWriter, r *http.Request, fragment string, data map[string]any, ampNames bool) {
	w.Header().Set("Vary", "HX-Request")
	if r.Header.Get("HX-Request") != "true" {
		g.render(w, r, data)
		return
	}
	data["ActorNames"] = g.actorNames(r)
	if ampNames {
		data["AmpNames"] = g.ampNames(r, data)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.ExecuteTemplate(w, fragment, data); err != nil {
		slog.Error("render fragment", "fragment", fragment, "error", err)
	}
}

// parseForm reads a form body of at most limit bytes.
func parseForm(w http.ResponseWriter, r *http.Request, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return r.ParseForm()
}

func (g *Gateway) render(w http.ResponseWriter, r *http.Request, data map[string]any) {
	data["AccountPage"] = g.cfg.AccountPage
	data["User"] = browserauth.User(r.Context())
	data["ActorNames"] = g.actorNames(r)
	data["AmpNames"] = g.ampNames(r, data)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, data); err != nil {
		slog.Error("render page", "error", err)
	}
}

// ampNames labels the verified project and thread IDs that data shows.
func (g *Gateway) ampNames(r *http.Request, data map[string]any) browserauth.AmpNames {
	var projects, threads []string
	operations, _ := data["Operations"].([]store.OperationSummary)
	for _, o := range operations {
		projects, threads = append(projects, o.AmpProjectID), append(threads, o.AmpThreadID)
	}
	requests, _ := data["Requests"].([]store.AuditRequest)
	for _, req := range requests {
		projects, threads = append(projects, req.Operation.AmpProjectID), append(threads, req.Operation.AmpThreadID)
	}
	if op, _ := data["Operation"].(store.Operation); op.AmpThreadID != "" {
		projects, threads = append(projects, op.AmpProjectID), append(threads, op.AmpThreadID)
	}
	if p, _ := data["Proposal"].(policyProposal); p.Identity.ThreadID != "" {
		projects, threads = append(projects, p.Identity.ProjectID), append(threads, p.Identity.ThreadID)
	}
	grants, _ := data["ApprovalGrants"].([]store.ApprovalGrant)
	for _, grant := range grants {
		if grant.Scope == "project" {
			projects = append(projects, grant.AmpProjectID)
		} else {
			threads = append(threads, grant.AmpThreadID)
		}
	}
	if g.AmpNames != nil && len(projects)+len(threads) > 0 {
		return g.AmpNames(r.Context(), projects, threads)
	}
	return browserauth.AmpNames{}
}

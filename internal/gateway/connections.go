package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/policy"
	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"ampcode.com/lox/amp-mcp-gateway/internal/upstream"
)

// Catalogue is the owner-editable part of Config: connections, integrations,
// tools and their policies. It becomes the source of truth after the first
// browser save; identity and deployment settings stay in the startup
// configuration. Tool.Policy here is the owner's exception, empty when the tool
// inherits its connection default (see effectivePolicy).
type Catalogue struct {
	Connections        []upstream.Connection
	Integrations       []Integration `json:",omitempty"`
	Tools              []Tool
	ToolDefaults       map[string]string `json:",omitempty"`
	PrivateConnections map[string]bool   `json:",omitempty"`
	// DisabledConnections keeps credentials and policies while hiding tools from agents.
	DisabledConnections map[string]bool `json:",omitempty"`
}

// persistedCatalogue reads records written by earlier versions of the secrets
// branch so they can move to dedicated rollback-safe storage.
type persistedCatalogue struct {
	Catalogue
	Secrets []Integration `json:",omitempty"`
}

// LoadCatalogue restores saved connections and policies before startup validation.
func LoadCatalogue(ctx context.Context, cfg *Config, s *store.Store) error {
	startup := slices.Clone(cfg.Connections)
	raw, err := s.LoadCatalogue(ctx)
	if err != nil {
		return err
	}
	storedSecrets, err := s.LoadSecrets(ctx)
	if err != nil {
		return err
	}
	if raw == nil && len(storedSecrets) == 0 {
		return javascriptGenerations(ctx, cfg, nil, s)
	}
	var c Catalogue
	hadEmbeddedSecrets := false
	if raw != nil {
		var persisted persistedCatalogue
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber() // Reloads must preserve reviewed JavaScript artifact bindings.
		if err := decoder.Decode(&persisted); err != nil {
			return err
		}
		if decoder.Decode(new(any)) != io.EOF {
			return errors.New("invalid stored catalogue")
		}
		c = persisted.Catalogue
		c.Integrations = append(c.Integrations, persisted.Secrets...)
		hadEmbeddedSecrets = slices.ContainsFunc(c.Integrations, func(integration Integration) bool {
			return integration.Provider == secretProvider
		})
	}
	// Catalogues saved before the native Chrome integration was removed still
	// hold its connection and tools. The next save persists the removal.
	c.Connections = slices.DeleteFunc(c.Connections, func(connection upstream.Connection) bool {
		if connection.Browser {
			c.Tools = slices.DeleteFunc(c.Tools, func(tool Tool) bool { return tool.Connection == connection.ID })
			delete(c.ToolDefaults, connection.ID)
			delete(c.PrivateConnections, connection.ID)
			delete(c.DisabledConnections, connection.ID)
		}
		return connection.Browser
	})
	secretIDs := slices.Sorted(maps.Keys(storedSecrets))
	for _, id := range secretIDs {
		encoded := storedSecrets[id]
		var secret Integration
		if err := json.Unmarshal(encoded, &secret); err != nil || secret.ID != id || secret.Provider != secretProvider {
			return errors.New("invalid stored secret integration")
		}
		c.Integrations = slices.DeleteFunc(c.Integrations, func(integration Integration) bool { return integration.ID == id })
		c.Integrations = append(c.Integrations, secret)
	}
	used := make(map[string]bool, len(c.Connections)+len(c.Integrations))
	for _, connection := range c.Connections {
		used[connection.ID] = true
	}
	for _, integration := range c.Integrations {
		if integration.Provider != secretProvider {
			used[integration.ID] = true
		}
	}
	recoveredCollision := false
	for i := range c.Integrations {
		secret := &c.Integrations[i]
		if secret.Provider != secretProvider {
			continue
		}
		if !connectionID.MatchString(secret.ID) {
			return errors.New("invalid stored secret integration")
		}
		if used[secret.ID] {
			secret.ID = recoveredSecretID(secret.ID, used)
			recoveredCollision = true
		}
		used[secret.ID] = true
	}
	if hadEmbeddedSecrets || recoveredCollision {
		migrated, secrets, err := encodeCatalogue(c)
		if err != nil {
			return err
		}
		if err := s.MigrateCatalogueSecrets(ctx, migrated, secrets); err != nil {
			return err
		}
	}
	cfg.Catalogue = c
	if err := reconcileJavaScript(cfg, startup); err != nil {
		return err
	}
	return javascriptGenerations(ctx, cfg, c.Connections, s)
}

func recoveredSecretID(id string, used map[string]bool) string {
	for n := 1; ; n++ {
		suffix := "_recovered"
		if n > 1 {
			suffix += "_" + strconv.Itoa(n)
		}
		base := id
		if len(base)+len(suffix) > 60 {
			base = base[:60-len(suffix)]
		}
		if candidate := base + suffix; !used[candidate] {
			return candidate
		}
	}
}

func (g *Gateway) catalogue() Catalogue {
	tools, defaults := slices.Clone(g.cfg.Tools), maps.Clone(g.cfg.ToolDefaults)
	for _, integration := range g.cfg.Integrations {
		generated := integrationTool(integration, "")
		tools = slices.DeleteFunc(tools, func(t Tool) bool { return t.ID == generated.ID })
		delete(defaults, integration.ID)
	}
	return Catalogue{Connections: slices.Clone(g.cfg.Connections), Integrations: slices.Clone(g.cfg.Integrations), Tools: tools, ToolDefaults: defaults, PrivateConnections: maps.Clone(g.cfg.PrivateConnections), DisabledConnections: maps.Clone(g.cfg.DisabledConnections)}
}

func validPolicy(policy string) bool {
	return policy == "deny" || policy == "require_approval" || policy == "allow"
}

func (cfg Config) privateConnection(id string) bool {
	for _, c := range cfg.Connections {
		if c.ID == id && c.JavaScript != nil && c.SecretRef != "" && cfg.PrivateConnections[c.SecretRef] {
			return true
		}
	}
	return cfg.PrivateConnections[id]
}

func (cfg Config) disabledConnection(id string) bool { return cfg.DisabledConnections[id] }

// idInUse reports whether a connection or integration already has id: both
// share one namespace, because their tools and bindings are keyed by it.
func (cfg Config) idInUse(id string) bool {
	return slices.ContainsFunc(cfg.Connections, func(c upstream.Connection) bool { return c.ID == id }) ||
		slices.ContainsFunc(cfg.Integrations, func(i Integration) bool { return i.ID == id })
}

// effectivePolicy is the policy that applies to t: its own exception, or else
// its connection's default. Compiled tools carry this value; the catalogue
// keeps the exception.
func (cfg Config) effectivePolicy(t Tool) string {
	if t.Policy != "" {
		return t.Policy
	}
	return cfg.defaultPolicy(t.Connection)
}

func (cfg Config) defaultPolicy(id string) string {
	if policy := cfg.ToolDefaults[id]; policy != "" {
		return policy
	}
	return "require_approval"
}

func encodeCatalogue(c Catalogue) ([]byte, map[string][]byte, error) {
	persisted := c
	persisted.Integrations = slices.DeleteFunc(slices.Clone(c.Integrations), func(integration Integration) bool { return integration.Provider == secretProvider })
	raw, err := json.Marshal(persisted)
	if err != nil {
		return nil, nil, err
	}
	secrets := map[string][]byte{}
	for _, integration := range c.Integrations {
		if integration.Provider != secretProvider {
			continue
		}
		encoded, err := json.Marshal(integration)
		if err != nil {
			return nil, nil, err
		}
		secrets[integration.ID] = encoded
	}
	return raw, secrets, nil
}

// Caller holds g.mu. Validate before persistence; publish only after commit.
func (g *Gateway) saveCatalogue(ctx context.Context, c Catalogue, events ...store.Event) error {
	return g.commitCatalogue(ctx, c, nil, events...)
}

// connectionChange marks a catalogue that differs from the current one only in
// connection id. Other connections keep their queued requests and standing
// approvals. Removal also deletes the connection's stored OAuth credentials.
type connectionChange struct {
	id, reason string
	remove     bool
}

// Caller holds g.mu. A nil change revokes all queued and standing authority.
func (g *Gateway) commitCatalogue(ctx context.Context, c Catalogue, change *connectionChange, events ...store.Event) error {
	revision := digest(g.catalogue())
	next := g.cfg
	next.Catalogue = c
	// Invalidate dependent reviews even across rotate/revert and remove/recreate.
	// Clone definitions before changing generations: failed saves leave live code intact.
	for i, connection := range c.Connections {
		ref := connection.SecretRef
		if connection.JavaScript == nil || ref == "" {
			continue
		}
		before, after := g.cfg.secret(ref), next.secret(ref)
		if before.ID != after.ID || before.Credential != after.Credential || before.Policy != after.Policy || g.cfg.PrivateConnections[ref] != next.PrivateConnections[ref] || g.cfg.DisabledConnections[ref] != next.DisabledConnections[ref] {
			definition := *connection.JavaScript
			definition.Generation = rand.Text()
			c.Connections[i].JavaScript = &definition
		}
	}
	manager, err := upstream.New(next.BaseURL, next.UpstreamConnections(), g.store)
	if err != nil {
		return errors.New("invalid connection configuration")
	}
	compiled, err := compile(next)
	if err != nil {
		return err
	}
	raw, secrets, err := encodeCatalogue(c)
	if err != nil {
		return err
	}
	switch {
	case change == nil:
		// Protect history durably without persisting inherited restrictions as
		// editable connection settings: rebinding must not expose older results.
		private := make(map[string]bool, len(c.PrivateConnections))
		maps.Copy(private, c.PrivateConnections)
		for _, connection := range next.Connections {
			if next.privateConnection(connection.ID) {
				private[connection.ID] = true
			}
		}
		err = g.store.SaveCatalogueProtectingWithSecrets(ctx, raw, private, secrets, events...)
		if err == nil {
			g.upstream.Install(manager)
		}
	case change.remove:
		err = g.upstream.Remove(change.id, manager, func() error {
			return g.store.SaveConnectionCatalogue(ctx, raw, change.id, change.reason, true, events...)
		})
	default:
		err = g.store.SaveConnectionCatalogue(ctx, raw, change.id, change.reason, false, events...)
		if err == nil {
			g.upstream.Install(manager)
		}
	}
	if err != nil {
		return errors.New("could not save; wait for running operations to finish and try again")
	}
	g.cfg.Catalogue = compiled.cfg.Catalogue
	g.tools, g.schemas, g.bindings = compiled.tools, compiled.schemas, compiled.bindings
	// Agent proposals never outlive a save, even an identical one. Tool-permission
	// drafts survive an unchanged save, so the owner keeps unsaved choices, but
	// are cleared on any change so a later revert cannot revive them.
	if digest(g.catalogue()) != revision {
		clear(g.drafts)
	}
	clear(g.proposals)
	clear(g.integrationProposals)
	return nil
}

type toolDraft struct {
	Connection  string
	Revision    string
	Tools       []Tool
	Expires     time.Time
	Default     string
	Private     bool
	Changes     map[string]string // Non-nil for discovery reviews, even without changes.
	Removed     []string
	Suggestions map[string]policy.Suggestion
}

func (draft toolDraft) edit(values url.Values) (toolDraft, error) {
	draft.Default = values.Get("default_policy")
	draft.Private = values.Has("private_connection")
	if !validPolicy(draft.Default) {
		return draft, errors.New("Choose a connection default.")
	}
	draft.Tools = append([]Tool(nil), draft.Tools...)
	for i := range draft.Tools {
		policy := values.Get("policy_" + strconv.Itoa(i))
		if policy != "inherit" && !validPolicy(policy) {
			return draft, errors.New("Choose a policy for every tool.")
		}
		if policy == "inherit" {
			policy = ""
		}
		draft.Tools[i].Policy = policy
	}
	return draft, nil
}

// Caller holds g.mu. Reviews also support editing saved policies while offline.
func (g *Gateway) newDraft(draft toolDraft) (string, error) {
	found := false
	for _, c := range g.cfg.Connections {
		if c.ID == draft.Connection {
			found = true
			break
		}
	}
	if !found {
		return "", errors.New("unknown connection")
	}
	draft.Revision = digest(g.catalogue())
	if draft.Default == "" {
		draft.Default = g.cfg.defaultPolicy(draft.Connection)
	}
	draft.Expires = time.Now().Add(10 * time.Minute)
	// Page views replace offline edits for this connection, not discovery reviews.
	ticket, ok := addTicket(&g.drafts, draft, func(old toolDraft) bool {
		return draft.Changes == nil && old.Changes == nil && old.Connection == draft.Connection
	})
	if !ok {
		return "", errors.New("Too many open reviews. Wait ten minutes and try again.")
	}
	return ticket, nil
}

var connectionID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,60}$`)

func (g *Gateway) registerConnections(mux *http.ServeMux) {
	mux.HandleFunc("GET /policy-proposals/{ticket}", g.reviewPolicies)
	mux.HandleFunc("POST /policy-proposals/{ticket}/{decision}", g.decidePolicies)
	mux.HandleFunc("GET /connections/new", func(w http.ResponseWriter, r *http.Request) { g.addPage(w, r, nil, "", false) })
	mux.HandleFunc("POST /connections/detect", g.detectConnection)
	mux.HandleFunc("POST /connections", g.addConnection)
	mux.HandleFunc("GET /connections/{id}/tools", g.connectionTools)
	mux.HandleFunc("POST /connections/{id}/discover", g.discoverTools)
	mux.HandleFunc("POST /connections/{id}/tools", g.saveTools)
	mux.HandleFunc("POST /connections/{id}/disable", func(w http.ResponseWriter, r *http.Request) { g.setConnectionDisabled(w, r, true) })
	mux.HandleFunc("POST /connections/{id}/enable", func(w http.ResponseWriter, r *http.Request) { g.setConnectionDisabled(w, r, false) })
	mux.HandleFunc("POST /connections/{id}/remove", g.removeConnection)
	mux.HandleFunc("POST /connections/{id}/test", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		g.mu.RLock()
		exists := false
		for _, c := range g.cfg.Connections {
			if c.ID == id {
				exists = true
			}
		}
		g.mu.RUnlock()
		if !exists {
			http.NotFound(w, r)
			return
		}
		// Only presentation-safe health is returned, never provider errors or tools.
		_ = g.upstream.TestConnection(r.Context(), id)
		if r.Header.Get("Accept") == "text/vnd.gateway.connection-row+html" {
			// The summary is swapped out of band so bulk tests keep the header counts current.
			rows, err := g.connectionRows(r.Context())
			i := slices.IndexFunc(rows, func(row connectionRow) bool { return row.ID == id })
			if err != nil || i < 0 {
				http.Error(w, "could not render connection status", 500)
				return
			}
			summary := summarizeConnections(rows)
			summary.OOB = true
			var b bytes.Buffer
			if err := page.ExecuteTemplate(&b, "connection-row", rows[i]); err != nil {
				http.Error(w, "could not render connection status", 500)
				return
			}
			if err := page.ExecuteTemplate(&b, "connection-summary", summary); err != nil {
				http.Error(w, "could not render connection status", 500)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(b.Bytes())
			return
		}
		if r.Header.Get("Accept") == "text/vnd.gateway.health+html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if err := page.ExecuteTemplate(w, "health", g.upstream.Health(r.Context(), id)); err != nil {
				http.Error(w, "could not render connection status", 500)
			}
			return
		}
		http.Redirect(w, r, "/connections/"+id+"/tools", http.StatusSeeOther)
	})
}

func (g *Gateway) detectConnection(w http.ResponseWriter, r *http.Request) {
	if parseForm(w, r, 16<<10) != nil {
		http.Error(w, "invalid form", 400)
		return
	}
	raw := strings.TrimSpace(r.PostForm.Get("url"))
	values := map[string]string{"url": raw}
	if r.PostForm.Has("edit") {
		g.addPage(w, r, values, "", false)
		return
	}
	switch {
	case g.cfg.DemoOAuth != nil && raw == g.cfg.DemoOAuth.URL:
		values["auth"], values["id"] = "oauth", "notes"
	case g.cfg.DemoServer != "" && raw == g.cfg.DemoServer:
		values["auth"], values["id"] = "none", "sample"
	default:
		if err := upstream.ValidatePublicURL(raw); err != nil || len(raw) > 2048 {
			message := "The server URL is too long."
			if err != nil {
				message = err.Error()
			}
			w.WriteHeader(400)
			g.addPage(w, r, values, message, false)
			return
		}
		values["auth"] = upstream.DetectAuthentication(r.Context(), upstream.Connection{URL: raw, PublicOnly: true})
		u, _ := url.Parse(raw)
		values["id"] = "server"
		for _, part := range strings.Split(strings.ToLower(u.Hostname()), ".") {
			if part != "www" && part != "api" && part != "mcp" && connectionID.MatchString(part) {
				values["id"] = part
				break
			}
		}
	}
	base := values["id"]
	g.mu.RLock()
	for i := 2; g.cfg.idInUse(values["id"]); i++ {
		suffix := "-" + strconv.Itoa(i)
		values["id"] = base[:min(len(base), 60-len(suffix))] + suffix
	}
	g.mu.RUnlock()
	g.addPage(w, r, values, "", false)
}

func (g *Gateway) addPage(w http.ResponseWriter, r *http.Request, values map[string]string, message string, existingClientRequired bool) {
	_, settings := values["auth"]
	g.render(w, r, map[string]any{
		"AddConnection": true, "DemoServer": g.cfg.DemoServer, "DemoOAuth": g.cfg.DemoOAuth, "Settings": settings, "JevAvailable": g.policyClient.Key != "",
		"Values": values, "Error": message, "BaseURL": g.cfg.BaseURL, "ExistingOAuthClientRequired": existingClientRequired,
	})
}

func (g *Gateway) addConnection(w http.ResponseWriter, r *http.Request) {
	if parseForm(w, r, 32<<10) != nil {
		http.Error(w, "invalid form", 400)
		return
	}
	values := map[string]string{}
	for _, key := range []string{"id", "url", "account", "auth", "client_id"} {
		values[key] = strings.TrimSpace(r.PostForm.Get(key))
	}
	existingClientRequired := false
	fail := func(message string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(400)
		g.addPage(w, r, values, message, existingClientRequired)
	}
	if !connectionID.MatchString(values["id"]) {
		fail("Use 1–60 letters, numbers, dashes or underscores for the connection name.")
		return
	}
	if len(values["account"]) > 200 || len(values["url"]) > 2048 || len(values["client_id"]) > 1024 {
		fail("One of the fields is too long.")
		return
	}
	sample := g.cfg.DemoServer != "" && values["url"] == g.cfg.DemoServer && values["auth"] == "none"
	demoOAuth := g.cfg.DemoOAuth != nil && values["url"] == g.cfg.DemoOAuth.URL && values["auth"] == "oauth"
	if !sample && !demoOAuth {
		if err := upstream.ValidatePublicURL(values["url"]); err != nil {
			fail(err.Error())
			return
		}
	}
	g.mu.RLock()
	exists := g.cfg.idInUse(values["id"])
	g.mu.RUnlock()
	if exists {
		fail("That connection name is already in use.")
		return
	}
	c := upstream.Connection{ID: values["id"], URL: values["url"], Account: values["account"], PublicOnly: !sample}
	switch values["auth"] {
	case "none":
		c.NoAuth = true
	case "bearer":
		c.BearerToken = strings.TrimSpace(r.PostForm.Get("token"))
		if c.BearerToken == "" || strings.ContainsAny(c.BearerToken, "\r\n") {
			fail("Enter a bearer token without line breaks.")
			return
		}
	case "oauth":
		if demoOAuth {
			c.PublicOnly = false
			c.OAuth = g.cfg.DemoOAuth.OAuth
			break
		}
		var err error
		c.OAuth, err = upstream.DiscoverOAuth(r.Context(), c.URL, g.cfg.BaseURL+"/connections/"+c.ID+"/callback", values["client_id"], strings.TrimSpace(r.PostForm.Get("client_secret")))
		if err != nil {
			existingClientRequired = errors.Is(err, upstream.ErrOAuthClientIDRequired)
			fail(err.Error())
			return
		}
	default:
		fail("Choose an authentication method.")
		return
	}
	g.mu.Lock()
	if g.cfg.idInUse(c.ID) {
		g.mu.Unlock()
		fail("That connection name is already in use.")
		return
	}
	next := g.catalogue()
	next.Connections = append(append([]upstream.Connection(nil), next.Connections...), c)
	err := g.saveCatalogue(r.Context(), next)
	g.mu.Unlock()
	if err != nil {
		fail(err.Error())
		return
	}
	if c.OAuth == nil && r.PostForm.Has("review") {
		g.reviewTools(w, r, c.ID, "", r.PostForm.Has("use_jev"))
		return
	}
	http.Redirect(w, r, "/connections/"+c.ID+"/tools", http.StatusSeeOther)
}

// Caller holds g.mu.
func (g *Gateway) remoteConnection(id string) bool {
	return slices.ContainsFunc(g.cfg.Connections, func(c upstream.Connection) bool { return c.ID == id })
}

// setConnectionDisabled hides a remote connection's tools from agents without
// forgetting its credentials or saved permissions. Disabling denies its queued
// requests and revokes its standing approvals; other connections are unaffected.
func (g *Gateway) setConnectionDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	id := r.PathValue("id")
	g.mu.Lock()
	if !g.remoteConnection(id) {
		g.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	var err error
	if g.cfg.disabledConnection(id) != disabled {
		next := g.catalogue()
		if next.DisabledConnections == nil {
			next.DisabledConnections = map[string]bool{}
		}
		kind := "connection-enabled"
		if disabled {
			next.DisabledConnections[id] = true
			kind = "connection-disabled"
		} else {
			delete(next.DisabledConnections, id)
		}
		err = g.commitCatalogue(r.Context(), next, &connectionChange{id: id, reason: kind}, store.Event{Kind: kind, Actor: browserActor(r)})
	}
	g.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/connections/"+id+"/settings", http.StatusSeeOther)
}

// removeConnection deletes a remote connection, its saved tools and policies,
// and every stored OAuth credential for it. Its queued requests are denied and
// its standing approvals revoked; audit history and past results remain.
func (g *Gateway) removeConnection(w http.ResponseWriter, r *http.Request) {
	if parseForm(w, r, 4096) != nil || r.PostForm.Get("confirm") != "remove" {
		http.Error(w, "Confirm removal to delete this connection.", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	g.mu.Lock()
	i := slices.IndexFunc(g.cfg.Connections, func(c upstream.Connection) bool { return c.ID == id })
	if i < 0 {
		g.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	c := g.cfg.Connections[i]
	// Startup configuration reinstalls JavaScript connections, so removal here would not last.
	if c.JavaScript != nil && !c.ManagedJavaScript {
		g.mu.Unlock()
		http.Error(w, "JavaScript connections are installed by the operator. Disable it here, or uninstall it from the gateway configuration.", http.StatusConflict)
		return
	}
	back := "/connections"
	if c.Relay != nil {
		back = "/integrations/devices"
	}
	next := g.catalogue()
	next.Connections = slices.Delete(next.Connections, i, i+1)
	next.Tools = slices.DeleteFunc(next.Tools, func(t Tool) bool { return t.Connection == id })
	delete(next.ToolDefaults, id)
	delete(next.PrivateConnections, id)
	delete(next.DisabledConnections, id)
	err := g.commitCatalogue(r.Context(), next, &connectionChange{id: id, reason: "connection-removed", remove: true}, store.Event{Kind: "connection-removed", Actor: browserActor(r)})
	g.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// Return only presentation-safe connection fields; credentials never reach templates.
func (g *Gateway) connectionView(id string) map[string]any {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var connection map[string]any
	for _, c := range g.cfg.Connections {
		if c.ID == id {
			connection = map[string]any{"ID": c.ID, "URL": c.URL, "Account": c.Account, "OAuth": c.OAuth != nil, "ReviewOAuth": c.OAuth != nil, "Disabled": g.cfg.disabledConnection(c.ID)}
			if c.JavaScript != nil {
				def := *c.JavaScript
				def.Source, def.SourceFile, def.Generation = "", "", ""
				manifest, _ := json.Marshal(def)
				connection["JavaScript"] = true
				connection["ManagedJavaScript"] = c.ManagedJavaScript
				connection["SecretRef"] = c.SecretRef
				connection["SecretName"] = g.cfg.secret(c.SecretRef).Account
				connection["ToolCount"] = len(c.JavaScript.Tools)
				connection["BrokerAuth"] = c.JavaScript.Auth
				connection["InheritedPrivate"] = c.SecretRef != "" && g.cfg.PrivateConnections[c.SecretRef]
				resolved := g.cfg.resolveJavaScriptSecret(c)
				connection["SecretUnavailable"] = c.SecretRef != "" && resolved.BearerToken == ""
				connection["URL"] = c.JavaScript.Origin
				connection["Source"] = c.JavaScript.Source
				connection["Manifest"] = prettyJSON(manifest)
				connection["Artifact"] = g.javascriptArtifact(id)
				reviewed := false
				for _, tool := range g.cfg.Tools {
					if tool.Connection == id {
						reviewed = true
						if tool.Artifact != connection["Artifact"] {
							connection["ReviewRequired"] = true
						}
					}
				}
				connection["ReviewRequired"] = !reviewed || connection["ReviewRequired"] == true
				switch {
				case connection["Disabled"] == true:
					connection["IntegrationStatus"] = "Disabled"
				case connection["SecretUnavailable"] == true:
					connection["IntegrationStatus"] = "Secret unavailable"
				case connection["ReviewRequired"] == true:
					connection["IntegrationStatus"] = "Needs review"
				default:
					connection["IntegrationStatus"] = "Active"
				}
			}
			if c.Relay != nil {
				g.relayView(connection, c)
				connection["HasTools"] = slices.ContainsFunc(g.cfg.Tools, func(t Tool) bool { return t.Connection == id })
			}
			if c.OAuth != nil {
				connection["AuthURL"], connection["TokenURL"], connection["Scopes"] = c.OAuth.AuthURL, c.OAuth.TokenURL, strings.Join(c.OAuth.Scopes, " ")
			}
		}
	}
	return connection
}

// connectionRow summarizes one dashboard connection. Last calls come from the
// durable ledger; health checks are process-local observations.
type connectionRow struct {
	ID, Account, Auth, Fix, Policies string
	Private, Disabled, Attention     bool
	Health                           upstream.Health
	Tools                            int
	LastCall                         string
	LastCallAt                       time.Time
}

type connectionSummary struct {
	Total, Attention, Untested int
	OOB                        bool
}

func summarizeConnections(rows []connectionRow) connectionSummary {
	summary := connectionSummary{Total: len(rows)}
	for _, row := range rows {
		if row.Attention {
			summary.Attention++
		}
		if row.Health.Status == "Not tested" {
			summary.Untested++
		}
	}
	return summary
}

// connectionRows lists connections, with those needing owner action first.
func (g *Gateway) connectionRows(ctx context.Context) ([]connectionRow, error) {
	calls, err := g.store.RecentCalls(ctx)
	if err != nil {
		return nil, err
	}
	g.mu.RLock()
	rows := []connectionRow{}
	for _, c := range g.cfg.Connections {
		row := connectionRow{ID: c.ID, Account: c.Account, Auth: "Bearer", Private: g.cfg.privateConnection(c.ID), Disabled: g.cfg.disabledConnection(c.ID)}
		if c.JavaScript != nil {
			row.Auth = "JavaScript"
		} else if c.Relay != nil {
			row.Auth = "Local relay"
		} else if c.OAuth != nil {
			row.Auth = "OAuth"
		} else if c.NoAuth {
			row.Auth = "No auth"
		}
		var allowed, approval, blocked int
		for _, t := range g.cfg.Tools {
			if t.Connection != c.ID {
				continue
			}
			row.Tools++
			switch g.cfg.effectivePolicy(t) {
			case "allow":
				allowed++
			case "deny":
				blocked++
			default:
				approval++
			}
		}
		var policies []string
		for _, p := range []struct {
			n     int
			label string
		}{{allowed, "allowed"}, {approval, "need approval"}, {blocked, "blocked"}} {
			if p.n > 0 {
				policies = append(policies, strconv.Itoa(p.n)+" "+p.label)
			}
		}
		row.Policies = strings.Join(policies, " · ")
		if call, ok := calls[c.ID]; ok {
			row.LastCall, row.LastCallAt = call.Status, time.Unix(call.Time, 0)
		}
		rows = append(rows, row)
	}
	g.mu.RUnlock()
	for i := range rows {
		row := &rows[i]
		row.Health = g.upstream.Health(ctx, row.ID)
		if row.Disabled {
			continue // Agents cannot use it, so its health needs no action.
		}
		row.Attention = row.Tools == 0
		switch row.Health.Status {
		case "Healthy", "Connected", "Not tested", "Updating credentials", "Refresh delayed":
		case "Not connected":
			if row.Auth == "OAuth" && row.Tools == 0 {
				continue // Finish setup already leads to sign-in.
			}
			row.Attention, row.Fix = true, "Connect"
		case "Reconnect required", "Refresh uncertain":
			row.Attention, row.Fix = true, "Reconnect"
		default:
			row.Attention, row.Fix = true, "Settings"
		}
	}
	slices.SortStableFunc(rows, func(a, b connectionRow) int {
		if a.Attention == b.Attention {
			return 0
		}
		if a.Attention {
			return -1
		}
		return 1
	})
	return rows, nil
}

func (g *Gateway) connectionSettings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g.mu.RLock()
	remote := g.remoteConnection(id)
	g.mu.RUnlock()
	connection := g.connectionView(id)
	if !remote || connection == nil {
		http.NotFound(w, r)
		return
	}
	connection["Health"] = g.upstream.Health(r.Context(), id)
	g.render(w, r, map[string]any{"ConnectionSettings": true, "Connection": connection})
}

func (draft toolDraft) pending(cfg Config) bool {
	if draft.Default != cfg.defaultPolicy(draft.Connection) || draft.Private != cfg.PrivateConnections[draft.Connection] || len(draft.Changes)+len(draft.Removed) > 0 {
		return true
	}
	// Compare stored exceptions, not compiled policies: inheriting is distinct
	// from explicitly selecting the same permission as the default.
	stored := make(map[string]string, len(draft.Tools))
	for _, tool := range cfg.Tools {
		if tool.Connection == draft.Connection {
			stored[tool.ID] = tool.Policy
		}
	}
	for _, tool := range draft.Tools {
		if policy, ok := stored[tool.ID]; !ok || policy != tool.Policy {
			return true
		}
	}
	return len(stored) != len(draft.Tools)
}

func (g *Gateway) toolsPage(w http.ResponseWriter, r *http.Request, id string, tools []Tool, ticket, message string, saved bool) {
	connection := g.connectionView(id)
	g.mu.RLock()
	draft := g.drafts[ticket]
	pending := draft.pending(g.cfg)
	g.mu.RUnlock()
	if connection == nil {
		http.NotFound(w, nil)
		return
	}
	health := g.upstream.Health(r.Context(), id)
	connection["Health"] = health
	connection["ReviewOAuth"] = connection["OAuth"] == true && (health.Status == "Not connected" || health.Status == "Reconnect required" || health.Status == "Refresh uncertain")
	if connection["OAuth"] == true && connection["Disabled"] != true && len(tools) == 0 && draft.Changes == nil && message == "" {
		switch health.Status {
		case "Not connected", "Not tested", "Healthy":
			g.render(w, r, map[string]any{"OAuthSetup": true, "Connection": connection, "JevAvailable": g.policyClient.Key != ""})
			return
		}
	}
	rows := []map[string]any{}
	added, changed := 0, 0
	for _, tool := range tools {
		if draft.Changes[tool.ID] == "New" {
			added++
		}
		if draft.Changes[tool.ID] == "Changed" {
			changed++
		}
		schema, _ := json.Marshal(tool.InputSchema)
		rows = append(rows, map[string]any{"Tool": tool, "Schema": prettyJSON(schema), "Change": draft.Changes[tool.ID], "Suggestion": draft.Suggestions[tool.ID]})
	}
	g.render(w, r, map[string]any{
		"ToolReview": true, "Connection": connection, "Rows": rows, "Ticket": ticket, "Draft": draft,
		"JevAvailable": g.policyClient.Key != "", "Added": added, "Changed": changed, "Unchanged": len(tools) - added - changed,
		"Refreshed": draft.Changes != nil, "Pending": pending, "Error": message, "Saved": saved,
	})
}

func (g *Gateway) connectionTools(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g.mu.Lock()
	tools := []Tool{}
	for _, t := range g.cfg.Tools {
		if t.Connection == id {
			tools = append(tools, t)
		}
	}
	ticket, err := g.newDraft(toolDraft{Connection: id, Tools: tools, Private: g.cfg.PrivateConnections[id]})
	g.mu.Unlock()
	message := ""
	if err != nil {
		message = err.Error()
	}
	g.toolsPage(w, r, id, tools, ticket, message, r.URL.Query().Get("saved") == "1")
}

func (g *Gateway) discoverTools(w http.ResponseWriter, r *http.Request) {
	if parseForm(w, r, 64<<10) != nil {
		http.Error(w, "invalid form", 400)
		return
	}
	g.reviewTools(w, r, r.PathValue("id"), r.PostForm.Get("ticket"), !r.PostForm.Has("skip_jev"))
}

func (g *Gateway) reviewTools(w http.ResponseWriter, r *http.Request, id, previousTicket string, useJev bool) {
	var previous toolDraft
	g.mu.Lock()
	revision := digest(g.catalogue())
	previous.Private = g.cfg.PrivateConnections[id]
	if previousTicket != "" {
		var ok bool
		previous, ok = g.drafts[previousTicket]
		if !ok || previous.Connection != id || time.Now().After(previous.Expires) || previous.Revision != revision {
			g.mu.Unlock()
			http.Error(w, "Edit expired or configuration changed. Reopen saved permissions.", 409)
			return
		}
		var err error
		previous, err = previous.edit(r.PostForm)
		if err != nil {
			g.mu.Unlock()
			http.Error(w, err.Error(), 400)
			return
		}
		g.drafts[previousTicket] = previous
	}
	g.mu.Unlock()
	failed := func(message string) {
		if r.URL.Path == "/connections" {
			message = "Server added. " + message
		}
		g.toolsPage(w, r, id, previous.Tools, previousTicket, message, false)
	}
	discovered, err := g.upstream.ListTools(r.Context(), id)
	if err != nil {
		failed("Could not fetch tools. Check the URL and credentials, or connect OAuth first. Existing policies are unchanged.")
		return
	}
	tools := []Tool{}
	names := map[string]bool{}
	for _, remote := range discovered {
		if remote == nil || remote.Name == "" || len(remote.Name) > 200 || names[remote.Name] {
			failed("Server returned invalid or duplicate tool names.")
			return
		}
		names[remote.Name] = true
		raw, err := json.Marshal(remote.InputSchema)
		var schema map[string]any
		if err != nil || len(raw) > 256<<10 || json.Unmarshal(raw, &schema) != nil || schema == nil {
			failed("Server returned an invalid or oversized tool schema.")
			return
		}
		tools = append(tools, Tool{ID: id + "." + remote.Name, Connection: id, Name: remote.Name, Description: remote.Description, InputSchema: schema})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].ID < tools[j].ID })
	g.mu.Lock()
	if revision != digest(g.catalogue()) {
		g.mu.Unlock()
		g.toolsPage(w, r, id, nil, "", "Configuration changed while fetching. Fetch again.", false)
		return
	}
	draft := toolDraft{Connection: id, Tools: tools, Default: previous.Default, Private: previous.Private, Changes: map[string]string{}}
	for i := range tools {
		tools[i].Artifact = g.javascriptArtifact(id)
		if tools[i].Artifact != "" {
			tools[i].Policy = "require_approval"
			if g.cfg.defaultPolicy(id) == "deny" || draft.Default == "deny" {
				tools[i].Policy = "deny"
			}
		}
	}
	for i := range tools {
		draft.Changes[tools[i].ID] = "New"
		for _, old := range g.cfg.Tools {
			if old.Connection == id && old.Name == tools[i].Name {
				delete(draft.Changes, tools[i].ID)
				tools[i].ID = old.ID
				if digest(old.InputSchema) == digest(tools[i].InputSchema) && old.Description == tools[i].Description && old.Artifact == tools[i].Artifact {
					tools[i].Policy = old.Policy
				} else {
					draft.Changes[old.ID] = "Changed"
					tools[i].Policy = "require_approval"
					if old.Policy == "deny" || (old.Policy == "" && g.cfg.defaultPolicy(id) == "deny") {
						tools[i].Policy = "deny"
					}
				}
			}
		}
	}
	for _, old := range g.cfg.Tools {
		if old.Connection == id && !names[old.Name] {
			draft.Removed = append(draft.Removed, old.ID)
		}
	}
	// Preserve unsaved choices only when the definition the owner saw is unchanged.
	for i := range tools {
		for _, old := range previous.Tools {
			if old.Name != tools[i].Name {
				continue
			}
			if digest(old.InputSchema) == digest(tools[i].InputSchema) && old.Description == tools[i].Description && old.Artifact == tools[i].Artifact {
				tools[i].Policy = old.Policy
			} else {
				tools[i].Policy = "require_approval"
				if old.Policy == "deny" || (old.Policy == "" && previous.Default == "deny") {
					tools[i].Policy = "deny"
				}
			}
		}
	}
	if draft.Default == "" {
		draft.Default = g.cfg.defaultPolicy(id)
	}
	g.mu.Unlock()
	// Classification is advisory and may be slow. Never hold the catalogue lock
	// over a provider request, or publish its result without rechecking the snapshot.
	draft.suggestPolicies(r.Context(), useJev, g.policyClient, previous.Tools)
	// Keep explanations alongside preserved choices when refreshing an unsaved review.
	for _, tool := range draft.Tools {
		for _, old := range previous.Tools {
			if tool.Name == old.Name && tool.Description == old.Description && digest(tool.InputSchema) == digest(old.InputSchema) {
				if suggestion, ok := previous.Suggestions[old.ID]; ok {
					draft.Suggestions[tool.ID] = suggestion
				}
			}
		}
	}
	g.mu.Lock()
	if r.Context().Err() != nil {
		g.mu.Unlock()
		return // Keep the existing review; a disconnected owner cannot receive a new ticket.
	}
	current, exists := g.drafts[previousTicket]
	if revision != digest(g.catalogue()) || (previousTicket != "" && (!exists || time.Now().After(current.Expires) || digest(current) != digest(previous))) {
		g.mu.Unlock()
		http.Error(w, "Configuration or review changed while fetching. Reopen saved permissions.", 409)
		return
	}
	delete(g.drafts, previousTicket)
	ticket, err := g.newDraft(draft)
	g.mu.Unlock()
	message := ""
	if err != nil {
		message = err.Error()
	}
	g.toolsPage(w, r, id, tools, ticket, message, false)
}

func (g *Gateway) saveTools(w http.ResponseWriter, r *http.Request) {
	if parseForm(w, r, 64<<10) != nil {
		http.Error(w, "invalid form", 400)
		return
	}
	id, ticket := r.PathValue("id"), r.PostForm.Get("ticket")
	g.mu.Lock()
	draft, ok := g.drafts[ticket]
	if !ok || draft.Connection != id || time.Now().After(draft.Expires) || draft.Revision != digest(g.catalogue()) {
		g.mu.Unlock()
		http.Error(w, "Edit expired or configuration changed. Reopen saved permissions or fetch tools again.", 409)
		return
	}
	if r.PostForm.Has("tool") {
		if draft.pending(g.cfg) {
			g.mu.Unlock()
			http.Error(w, "Review pending changes before saving.", 409)
			return
		}
		index := slices.IndexFunc(draft.Tools, func(t Tool) bool { return t.ID == r.PostForm.Get("tool") })
		policy := r.PostForm.Get("policy")
		if index < 0 || (policy != "inherit" && !validPolicy(policy)) {
			g.mu.Unlock()
			http.Error(w, "Invalid tool or permission.", 400)
			return
		}
		if policy == "inherit" {
			policy = ""
		}
		next := g.catalogue()
		next.Tools = slices.Clone(next.Tools)
		for i, tool := range next.Tools {
			if tool.ID == draft.Tools[index].ID {
				next.Tools[i].Policy = policy
				break
			}
		}
		err := g.commitCatalogue(r.Context(), next, &connectionChange{id: id, reason: "permission-changed"})
		if err == nil {
			delete(g.drafts, ticket)
			draft.Tools = slices.Clone(draft.Tools)
			draft.Tools[index].Policy = policy
			ticket, err = g.newDraft(draft)
		}
		g.mu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"ticket": ticket})
		return
	}
	draft, err := draft.edit(r.PostForm)
	if err != nil {
		g.mu.Unlock()
		http.Error(w, err.Error(), 400)
		return
	}
	if draft.Default == "allow" && r.PostForm.Get("confirm_access") != "true" {
		for _, tool := range draft.Tools {
			if draft.Changes[tool.ID] != "" && tool.Policy == "" {
				g.mu.Unlock()
				http.Error(w, "Confirm new or changed tools that inherit Allow.", http.StatusBadRequest)
				return
			}
		}
	}
	next := g.catalogue()
	next.ToolDefaults = maps.Clone(next.ToolDefaults)
	if next.ToolDefaults == nil {
		next.ToolDefaults = map[string]string{}
	}
	next.ToolDefaults[id] = draft.Default
	next.PrivateConnections = maps.Clone(next.PrivateConnections)
	if next.PrivateConnections == nil {
		next.PrivateConnections = map[string]bool{}
	}
	if draft.Private {
		next.PrivateConnections[id] = true
	} else {
		delete(next.PrivateConnections, id)
	}
	next.Tools = nil
	for _, t := range g.cfg.Tools {
		if t.Connection != id {
			next.Tools = append(next.Tools, t)
		}
	}
	next.Tools = append(next.Tools, draft.Tools...)
	err = g.saveCatalogue(r.Context(), next)
	if err != nil {
		g.drafts[ticket] = draft
	} else {
		// A save can leave the catalogue unchanged and so keep other drafts,
		// but this ticket is spent: replaying it would revoke authority again.
		delete(g.drafts, ticket)
	}
	g.mu.Unlock()
	if err != nil {
		g.toolsPage(w, r, id, draft.Tools, ticket, err.Error(), false)
		return
	}
	http.Redirect(w, r, "/connections/"+id+"/tools?saved=1", http.StatusSeeOther)
}

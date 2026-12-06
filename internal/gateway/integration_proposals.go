package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"ampcode.com/lox/amp-mcp-gateway/internal/upstream"
)

type integrationInput struct {
	Bundle    javascriptUpload `json:"bundle"`
	SecretRef string           `json:"secret_ref" jsonschema:"Stored secret ID or unique display name. Only a reference; never send its value."`
}

type integrationProposal struct {
	Revision  string
	Expires   time.Time
	Identity  ampIdentity
	Bundle    javascriptUpload
	SecretRef string
	Replace   bool
}

func (g *Gateway) proposeIntegration(ctx context.Context, in integrationInput) (policyResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	identity, _ := ctx.Value(ampIdentityKey{}).(ampIdentity)
	if g.cfg.Demo && identity.UserID == "" {
		identity = demoIdentity(g.cfg.AmpUserID)
	}
	if identity.UserID != g.cfg.AmpUserID || !ampThreadID.MatchString(identity.ThreadID) {
		return policyResult{}, errors.New("verified Amp identity required")
	}
	// Retain independent bytes/maps: callers cannot edit a proposal after review.
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > 1<<20 {
		return policyResult{}, errors.New("proposal must be smaller than 1 MiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	in = integrationInput{}
	if err := decoder.Decode(&in); err != nil {
		return policyResult{}, errors.New("invalid integration proposal")
	}
	secret := g.cfg.secret(in.SecretRef)
	if secret.ID == "" {
		for _, candidate := range g.secretIntegrations() {
			if candidate.Account == in.SecretRef && identity.allows(g.cfg.privateConnection(candidate.ID)) {
				if secret.ID != "" {
					return policyResult{}, errors.New("secret name is ambiguous; supply its exact ID")
				}
				secret = candidate
			}
		}
	}
	if secret.ID == "" || !identity.allows(g.cfg.privateConnection(secret.ID)) {
		return policyResult{}, errors.New("secret unavailable; ask the owner to confirm its ID in Secrets")
	}
	p := integrationProposal{Revision: digest(g.catalogue()), Expires: time.Now().Add(proposalLifetime), Identity: identity, Bundle: in.Bundle, SecretRef: secret.ID}
	replaceID := ""
	for _, c := range g.cfg.Connections {
		if c.ID == in.Bundle.ID {
			if !c.ManagedJavaScript || !identity.allows(g.cfg.privateConnection(c.ID)) {
				return policyResult{}, errors.New("connection cannot be replaced by this proposal")
			}
			p.Replace, replaceID = true, c.ID
		}
	}
	if _, err := g.javascriptCandidate(p.Bundle, "", p.SecretRef, replaceID, g.javascriptArtifact(replaceID)); err != nil {
		return policyResult{}, err
	}
	if g.integrationProposals == nil {
		g.integrationProposals = map[string]integrationProposal{}
	}
	for ticket, old := range g.integrationProposals {
		if time.Now().After(old.Expires) {
			delete(g.integrationProposals, ticket)
		}
	}
	if len(g.integrationProposals) >= 32 {
		return policyResult{}, errors.New("too many pending integration proposals; they clear after 24 hours, on restart, or when the owner saves any configuration change")
	}
	ticket := rand.Text()
	actor := "amp:" + identity.UserID + " · thread " + identity.ThreadID + " · proposal " + digest(ticket)
	if err := g.store.AdmitEvent(ctx, store.Event{Kind: "integration-proposed", Actor: actor}); err != nil {
		return policyResult{}, errors.New("could not record integration proposal")
	}
	g.integrationProposals[ticket] = p
	return policyResult{ReviewURL: g.cfg.BaseURL + "/integration-proposals/" + ticket, Expires: p.Expires}, nil
}

func (g *Gateway) reviewIntegration(w http.ResponseWriter, r *http.Request) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	p, ok := g.integrationProposals[r.PathValue("ticket")]
	w.Header().Set("Cache-Control", "no-store")
	if !ok || time.Now().After(p.Expires) || p.Revision != digest(g.catalogue()) {
		http.Error(w, "Proposal expired or configuration changed. Ask the agent for a new proposal.", http.StatusConflict)
		return
	}
	raw, _ := json.MarshalIndent(p.Bundle.Tools, "", "  ")
	g.render(w, r, map[string]any{"Section": "integrations", "IntegrationProposal": true, "IntegrationDraft": p, "Manifest": string(raw), "SecretName": g.cfg.secret(p.SecretRef).Account, "SecretPrivate": g.cfg.privateConnection(p.SecretRef), "Ticket": r.PathValue("ticket")})
}

func (g *Gateway) decideIntegration(w http.ResponseWriter, r *http.Request, m *upstream.Manager) {
	decision, ticket := r.PathValue("decision"), r.PathValue("ticket")
	if decision != "install" && decision != "discard" {
		http.NotFound(w, r)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	p, ok := g.integrationProposals[ticket]
	if !ok || time.Now().After(p.Expires) || p.Revision != digest(g.catalogue()) {
		http.Error(w, "Proposal expired or configuration changed. Ask the agent for a new proposal.", http.StatusConflict)
		return
	}
	event := store.Event{Kind: "integration-discarded", Actor: browserActor(r) + " · proposal " + digest(ticket)}
	if decision == "discard" {
		if err := g.store.RecordEvent(r.Context(), event); err != nil {
			http.Error(w, "Could not record decision. Retry from the review page.", 409)
			return
		}
		delete(g.integrationProposals, ticket)
		http.Redirect(w, r, "/integrations", http.StatusSeeOther)
		return
	}
	replaceID := ""
	if p.Replace {
		replaceID = p.Bundle.ID
	}
	next, err := g.javascriptCandidate(p.Bundle, "", p.SecretRef, replaceID, g.javascriptArtifact(replaceID))
	if err == nil {
		event.Kind = "integration-installed"
		err = g.saveCatalogue(r.Context(), next, m, event)
	}
	if err != nil {
		http.Error(w, "Could not install. Configuration must remain unchanged and running operations must finish; retry from the review page.", 409)
		return
	}
	// Old tool-review drafts must not activate this new generation.
	clear(g.drafts)
	http.Redirect(w, r, "/connections/"+p.Bundle.ID+"/tools", http.StatusSeeOther)
}

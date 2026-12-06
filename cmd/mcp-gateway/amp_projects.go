package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/browserauth"
	"golang.org/x/oauth2"
)

// nameEntry caches one project or thread label. A zero label with a future
// deadline records a recent not-found or failed lookup.
type nameEntry struct {
	project browserauth.ProjectLabel
	title   string
	until   time.Time
}

// ampNames is optional page enrichment, never part of approval decisions.
// The account lock also covers login so refresh cannot overwrite reauthentication.
func (a *accountRuntime) ampNames(ctx context.Context, auth *browserauth.Auth, projects, threads []string) browserauth.AmpNames {
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	names := browserauth.AmpNames{Projects: map[string]browserauth.ProjectLabel{}, Threads: map[string]string{}}
	if a.names == nil || len(a.names) > 1000 {
		a.names = map[string]nameEntry{}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var token *oauth2.Token
	loaded := false
	lookup := func(key string, fetch func(*oauth2.Token) (nameEntry, error)) nameEntry {
		now := time.Now()
		if e, ok := a.names[key]; ok && now.Before(e.until) {
			return e
		}
		if !loaded {
			loaded, token = true, a.apiToken(ctx, auth)
		}
		if token == nil {
			return nameEntry{}
		}
		e, err := fetch(token)
		switch {
		case err == nil:
			e.until = now.Add(5 * time.Minute)
		case browserauth.IsNotFound(err):
			e = nameEntry{until: now.Add(5 * time.Minute)}
		default:
			e = nameEntry{until: now.Add(30 * time.Second)} // Back off failures too.
		}
		a.names[key] = e
		return e
	}
	for _, id := range projects {
		if _, done := names.Projects[id]; id == "" || done {
			continue
		}
		e := lookup("project:"+id, func(t *oauth2.Token) (nameEntry, error) {
			p, err := auth.LookupProject(ctx, t, id)
			return nameEntry{project: p}, err
		})
		if e.project.Name != "" {
			names.Projects[id] = e.project
		}
	}
	for _, id := range threads {
		if _, done := names.Threads[id]; id == "" || done {
			continue
		}
		e := lookup("thread:"+id, func(t *oauth2.Token) (nameEntry, error) {
			title, err := auth.LookupThreadTitle(ctx, t, id)
			return nameEntry{title: title}, err
		})
		if e.title != "" {
			names.Threads[id] = e.title
		}
	}
	return names
}

// ampScopesKey stores the scopes Amp granted at the owner's last sign-in.
const ampScopesKey = "amp-api-scopes/v1"

// threadNotifier posts thread notices with the account owner's own delegated
// token, so Amp accepts only that owner's orb threads in workspace.
type threadNotifier struct {
	account   *accountRuntime
	auth      *browserauth.Auth
	workspace string
}

// Reaches reports whether the thread is in the login application's workspace,
// the owner's last sign-in granted amp.api:threads:write, and the stored token
// is still usable or refreshable.
func (n threadNotifier) Reaches(ctx context.Context, workspace string) (bool, error) {
	if workspace == "" || workspace != n.workspace {
		return false, nil
	}
	// Wait for any refresh, which briefly stores the token without its refresh token.
	n.account.tokenMu.Lock()
	defer n.account.tokenMu.Unlock()
	scopes, err := n.account.store.LoadToken(ctx, ampScopesKey)
	if err != nil || !slices.Contains(strings.Fields(string(scopes)), "amp.api:threads:write") {
		return false, err
	}
	raw, err := n.account.store.LoadToken(ctx, "amp-api-oauth/v1")
	var token oauth2.Token
	if err != nil || len(raw) == 0 || json.Unmarshal(raw, &token) != nil {
		return false, err
	}
	return token.Valid() || token.RefreshToken != "", nil
}

// Notify posts one message. The account lock covers only loading and
// refreshing the token, never the post, so sign-in and pages do not wait on it.
func (n threadNotifier) Notify(ctx context.Context, thread, message string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	n.account.tokenMu.Lock()
	token := n.account.apiToken(ctx, n.auth)
	n.account.tokenMu.Unlock()
	if token == nil {
		return errors.New("no usable Amp API token; sign in again")
	}
	return n.auth.PostThreadMessage(ctx, token, thread, message)
}

// apiToken loads the stored Amp API token, refreshing it once when expired.
// The caller must hold tokenMu.
func (a *accountRuntime) apiToken(ctx context.Context, auth *browserauth.Auth) *oauth2.Token {
	raw, err := a.store.LoadToken(ctx, "amp-api-oauth/v1")
	var token oauth2.Token
	if err != nil || len(raw) == 0 || json.Unmarshal(raw, &token) != nil {
		return nil
	}
	if token.Valid() {
		return &token
	}
	if token.RefreshToken == "" {
		return nil
	}
	// Retire before dispatch: a crash, timeout or failed persistence must
	// never replay an ambiguously rotated refresh token. Sign in to recover.
	retired := token
	retired.RefreshToken = ""
	raw, err = json.Marshal(&retired)
	if err != nil || a.store.SaveToken(ctx, "amp-api-oauth/v1", raw) != nil {
		return nil
	}
	updated, err := auth.RefreshToken(ctx, &token)
	if err != nil {
		return nil
	}
	raw, err = json.Marshal(updated)
	if err != nil || a.store.SaveToken(ctx, "amp-api-oauth/v1", raw) != nil {
		return nil
	}
	return updated
}

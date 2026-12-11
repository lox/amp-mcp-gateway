package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/browserauth"
	"golang.org/x/oauth2"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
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

// apiToken loads the stored Amp API token, refreshing it once when expired.
// The caller must hold tokenMu.
func (a *accountRuntime) apiToken(ctx context.Context, auth *browserauth.Auth) *oauth2.Token {
	saved, err := a.loadAPIToken(ctx)
	if err != nil || saved == nil {
		return nil
	}
	token := *saved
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
	if a.saveAPIToken(ctx, &retired) != nil {
		return nil
	}
	updated, err := auth.RefreshToken(ctx, &token)
	if err != nil || a.saveAPIToken(ctx, updated) != nil {
		return nil
	}
	return updated
}

// loadAPIToken returns the owner's saved Amp API token, or nil if none.
// Callers hold tokenMu.
func (a *accountRuntime) loadAPIToken(ctx context.Context) (*oauth2.Token, error) {
	raw, err := a.store.LoadToken(ctx, store.KeyAmpAPIToken)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var token oauth2.Token
	if json.Unmarshal(raw, &token) != nil {
		return nil, errors.New("invalid saved Amp credentials")
	}
	return &token, nil
}

// saveAPIToken persists the owner's Amp API token. Callers hold tokenMu.
func (a *accountRuntime) saveAPIToken(ctx context.Context, token *oauth2.Token) error {
	raw, err := json.Marshal(token)
	if err != nil {
		return err
	}
	return a.store.SaveToken(ctx, store.KeyAmpAPIToken, raw)
}

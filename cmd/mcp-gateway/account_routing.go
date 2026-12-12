package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"ampcode.com/lox/amp-mcp-gateway/internal/browserauth"
	"ampcode.com/lox/amp-mcp-gateway/internal/gateway"
)

func (r *accountRegistry) browser(w http.ResponseWriter, req *http.Request) {
	r.mu.RLock()
	account := r.users[browserauth.Subject(req.Context())]
	r.mu.RUnlock()
	if account == nil {
		http.Error(w, "account unavailable", http.StatusForbidden)
		return
	}
	account.handler.ServeHTTP(w, req)
}

func (r *accountRegistry) reviewWebhook(w http.ResponseWriter, req *http.Request) {
	r.mu.RLock()
	var selected *accountRuntime
	for _, account := range r.users {
		if account.gateway.Reviews != nil && account.gateway.Reviews.Route() == req.PathValue("owner") {
			selected = account
			break
		}
	}
	r.mu.RUnlock()
	if selected == nil {
		http.NotFound(w, req)
		return
	}
	// The URL only routes; this account verifies its own App signature and ACL.
	selected.gateway.Reviews.Webhook(w, req)
}

func (r *accountRegistry) workload(w http.ResponseWriter, req *http.Request) {
	// The unverified hint selects a runtime, never grants access. Its Amp
	// middleware verifies signature, audience, expiry, token use and exact user.
	raw, _ := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	var hint struct {
		UserID string `json:"user_id"`
	}
	parts := strings.Split(raw, ".")
	if len(raw) <= 16384 && len(parts) == 3 {
		if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			_ = json.Unmarshal(payload, &hint)
		}
	}
	r.mu.RLock()
	account := r.users[hint.UserID]
	r.mu.RUnlock()
	if account == nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", 401)
		return
	}
	account.handler.ServeHTTP(w, req)
}

func accountHost(origin string) (string, error) {
	canonical, err := gateway.CanonicalOrigin(origin)
	return strings.TrimPrefix(canonical, "https://"), err
}

func accountRouter(expectedHost string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			fmt.Fprintln(w, "ok")
			return
		}
		host, err := accountHost("https://" + r.Host)
		if err != nil || host != expectedHost {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// relayPair and relayConnect route a local relay device to the account that
// issued its pairing token or pinned its key. Routing grants nothing: the
// account's handler verifies the device's signature.
func (r *accountRegistry) relayPair(w http.ResponseWriter, req *http.Request) {
	r.relayAccount(w, req, func(account *accountRuntime) bool {
		return account.upstream.OwnsRelayPairing(req.PathValue("token"))
	}, func(account *accountRuntime) { account.upstream.ServeRelayPair(w, req) })
}

func (r *accountRegistry) relayConnect(w http.ResponseWriter, req *http.Request) {
	r.relayAccount(w, req, func(account *accountRuntime) bool {
		return account.upstream.OwnsRelayKey(req.URL.Query().Get("key"))
	}, func(account *accountRuntime) { account.upstream.ServeRelayConnect(w, req) })
}

// A key pinned in more than one account has no single owner, so it is refused
// until one account revokes it.
func (r *accountRegistry) relayAccount(w http.ResponseWriter, req *http.Request, owns func(*accountRuntime) bool, serve func(*accountRuntime)) {
	var selected *accountRuntime
	for _, account := range r.accounts() {
		if owns(account) {
			if selected != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				fmt.Fprintln(w, `{"error":"ambiguous_key","message":"This device is paired with more than one account. Revoke it in all but one."}`)
				return
			}
			selected = account
		}
	}
	if selected == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintln(w, `{"error":"unknown_key","message":"This device is not paired, or its pairing address expired."}`)
		return
	}
	serve(selected)
}

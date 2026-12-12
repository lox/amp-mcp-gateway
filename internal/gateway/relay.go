package gateway

import (
	_ "embed"
	"errors"
	"net/http"
	"slices"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"ampcode.com/lox/amp-mcp-gateway/internal/upstream"
)

//go:embed relay.html
var relayHTML string

// registerRelay adds the owner's pairing controls for local relay connections.
// The device-facing endpoints are routed per account in cmd/mcp-gateway.
func (g *Gateway) registerRelay(mux *http.ServeMux) {
	mux.HandleFunc("POST /connections/{id}/relay/pair", func(w http.ResponseWriter, r *http.Request) {
		if !g.relayConnection(r.PathValue("id")) {
			http.NotFound(w, r)
			return
		}
		// Pairing state changes under g.mu, like approval and revocation.
		g.mu.Lock()
		_, err := g.upstream.StartRelayPairing(r.PathValue("id"))
		g.mu.Unlock()
		if err != nil {
			http.Error(w, "Could not start pairing.", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, "/connections/"+r.PathValue("id")+"/settings", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /connections/{id}/relay/cancel", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.upstream.CancelRelayPairing(r.PathValue("id"))
		g.mu.Unlock()
		http.Redirect(w, r, "/connections/"+r.PathValue("id")+"/settings", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /connections/{id}/relay/approve", func(w http.ResponseWriter, r *http.Request) {
		if parseForm(w, r, 4096) != nil {
			http.Error(w, "Invalid approval.", http.StatusBadRequest)
			return
		}
		id := r.PathValue("id")
		if !g.relayConnection(id) {
			http.NotFound(w, r)
			return
		}
		// Holding g.mu from reading the pairing to ending it serializes
		// approvals and revocations, so one pairing is approved at most once.
		g.mu.Lock()
		token, key, err := g.upstream.RelayKeyForApproval(id, r.PostForm.Get("code"))
		if err == nil {
			err = g.pinRelayKey(r, id, key, "relay-key-paired")
		}
		if err == nil {
			g.upstream.EndRelayPairing(token)
		}
		g.mu.Unlock()
		relayRedirect(w, r, id, err)
	})
	mux.HandleFunc("POST /connections/{id}/relay/revoke", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !g.relayConnection(id) {
			http.NotFound(w, r)
			return
		}
		g.mu.Lock()
		err := g.pinRelayKey(r, id, "", "relay-key-revoked")
		g.mu.Unlock()
		relayRedirect(w, r, id, err)
	})
}

func relayRedirect(w http.ResponseWriter, r *http.Request, id string, err error) {
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/connections/"+id+"/settings", http.StatusSeeOther)
}

func (g *Gateway) relayConnection(id string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return slices.ContainsFunc(g.cfg.Connections, func(c upstream.Connection) bool { return c.ID == id && c.Relay != nil })
}

// pinRelayKey saves key ("" revokes) as the only device allowed to serve id.
// Like reconnecting OAuth, it denies the connection's queued requests and
// revokes its standing approvals, and the key joins every tool's binding.
// Installing the change closes the previous device's socket. A key serves
// one connection only, so a device's socket has one owner. Caller holds g.mu.
func (g *Gateway) pinRelayKey(r *http.Request, id, key, kind string) error {
	next := g.catalogue()
	i := slices.IndexFunc(next.Connections, func(c upstream.Connection) bool { return c.ID == id && c.Relay != nil })
	if i < 0 {
		return errors.New("connection not found")
	}
	fingerprint := upstream.RelayKeyFingerprint(key)
	if key != "" && slices.ContainsFunc(next.Connections, func(c upstream.Connection) bool {
		return c.ID != id && c.Relay != nil && upstream.RelayKeyFingerprint(c.Relay.PublicKey) == fingerprint
	}) {
		return errors.New("this device is already paired with another connection; revoke it there first")
	}
	next.Connections[i].Relay = &upstream.RelayConfig{PublicKey: key}
	return g.commitCatalogue(r.Context(), next, &connectionChange{id: id, reason: "connection-reauthorized"}, store.Event{Kind: kind, Actor: browserActor(r)})
}

// relayView adds presentation-safe relay state to a connection view.
func (g *Gateway) relayView(connection map[string]any, c upstream.Connection) {
	connection["Relay"] = true
	connection["RelayCode"] = upstream.RelayCode(c.Relay.PublicKey)
	connection["RelayConnected"] = g.upstream.RelayConnected(c.ID)
	if pairing, ok := g.upstream.PendingRelayPairing(c.ID); ok {
		connection["RelayPairing"] = map[string]any{"Address": g.cfg.BaseURL + "/relay/pair/" + pairing.Token, "Code": pairing.Code, "Expires": pairing.Expires}
	}
}

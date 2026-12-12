package gateway

import (
	_ "embed"
	"errors"
	"net/http"
	"slices"
	"strings"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"ampcode.com/lox/amp-mcp-gateway/internal/upstream"
)

//go:embed relay.html
var relayHTML string

// registerRelay adds the owner's local device pages under Integrations. Each
// device is a relay connection, so its tools and permissions stay under
// Connections. The device-facing endpoints are routed per account in
// cmd/mcp-gateway.
func (g *Gateway) registerRelay(mux *http.ServeMux) {
	mux.HandleFunc("GET /integrations/devices", func(w http.ResponseWriter, r *http.Request) { g.devicesPage(w, r, nil, "") })
	mux.HandleFunc("POST /integrations/devices", g.addDevice)
	mux.HandleFunc("GET /integrations/devices/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		connection := g.connectionView(id)
		if !g.relayConnection(id) || connection == nil {
			http.NotFound(w, r)
			return
		}
		connection["Health"] = g.upstream.Health(r.Context(), id)
		g.render(w, r, map[string]any{"Section": "integrations", "DevicePage": true, "Connection": connection})
	})
	mux.HandleFunc("POST /integrations/devices/{id}/pair", func(w http.ResponseWriter, r *http.Request) {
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
		http.Redirect(w, r, "/integrations/devices/"+r.PathValue("id"), http.StatusSeeOther)
	})
	mux.HandleFunc("POST /integrations/devices/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.upstream.CancelRelayPairing(r.PathValue("id"))
		g.mu.Unlock()
		http.Redirect(w, r, "/integrations/devices/"+r.PathValue("id"), http.StatusSeeOther)
	})
	mux.HandleFunc("POST /integrations/devices/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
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
	mux.HandleFunc("POST /integrations/devices/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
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
	http.Redirect(w, r, "/integrations/devices/"+id, http.StatusSeeOther)
}

func (g *Gateway) devicesPage(w http.ResponseWriter, r *http.Request, values map[string]string, message string) {
	g.mu.RLock()
	var ids []string
	for _, c := range g.cfg.Connections {
		if c.Relay != nil {
			ids = append(ids, c.ID)
		}
	}
	g.mu.RUnlock()
	devices := []map[string]any{}
	for _, id := range ids {
		if view := g.connectionView(id); view != nil {
			devices = append(devices, view)
		}
	}
	if message != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
	}
	g.render(w, r, map[string]any{"Section": "integrations", "DevicesPage": true, "Devices": devices, "Values": values, "Error": message})
}

// addDevice creates a relay connection with no paired device and no tools.
func (g *Gateway) addDevice(w http.ResponseWriter, r *http.Request) {
	if parseForm(w, r, 4096) != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	values := map[string]string{"id": strings.TrimSpace(r.PostForm.Get("id")), "account": strings.TrimSpace(r.PostForm.Get("account"))}
	if !connectionID.MatchString(values["id"]) {
		g.devicesPage(w, r, values, "Use 1–60 letters, numbers, dashes or underscores for the connection name.")
		return
	}
	if len(values["account"]) > 200 {
		g.devicesPage(w, r, values, "The account label is too long.")
		return
	}
	g.mu.Lock()
	err := errors.New("That connection name is already in use.")
	if !g.cfg.idInUse(values["id"]) {
		next := g.catalogue()
		next.Connections = append(slices.Clone(next.Connections), upstream.Connection{ID: values["id"], Account: values["account"], Relay: &upstream.RelayConfig{}})
		err = g.saveCatalogue(r.Context(), next)
	}
	g.mu.Unlock()
	if err != nil {
		g.devicesPage(w, r, values, err.Error())
		return
	}
	http.Redirect(w, r, "/integrations/devices/"+values["id"], http.StatusSeeOther)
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

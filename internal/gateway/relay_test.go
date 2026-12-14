package gateway

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"ampcode.com/lox/amp-mcp-gateway/internal/upstream"
)

func TestRelayPairingIsApprovedAndRevokedOnTheDashboard(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"), base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	schema := map[string]any{"type": "object", "additionalProperties": false}
	cfg := Config{Settings: Settings{BaseURL: "http://localhost"}, AmpUserID: "owner", Demo: true, Catalogue: Catalogue{
		Connections: []upstream.Connection{{ID: "device", Relay: &upstream.RelayConfig{}}},
		Tools:       []Tool{{ID: "device.read", Connection: "device", Name: "read", Policy: "require_approval", InputSchema: schema}},
	}}
	m, err := upstream.New(cfg.BaseURL, cfg.UpstreamConnections(), s)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(cfg, s, m)
	if err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g, m)
	var in callInput
	in.RequestID = "queued-before-pairing"
	in.Calls = append(in.Calls, struct {
		ToolID    string         `json:"tool_id"`
		Arguments map[string]any `json:"arguments"`
	}{"device.read", map[string]any{}})
	queued, err := g.submit(agentCtx(t, g), in)
	if err != nil || queued.Status != store.OperationPending {
		t.Fatalf("submit = %+v, %v", queued, err)
	}

	if w := formRequest(h, cookie, "POST", "/integrations/devices/device/pair", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("start pairing = %d", w.Code)
	}
	pairing, ok := m.PendingRelayPairing("device")
	if !ok {
		t.Fatal("no pairing started")
	}
	settings := formRequest(h, cookie, "GET", "/integrations/devices/device", nil).Body.String()
	if !strings.Contains(settings, "http://localhost/relay/pair/"+pairing.Token) {
		t.Fatal("settings page does not show the pairing address")
	}

	// The device submits its key, signed for this gateway (the protocol's pairing message).
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	public := base64.StdEncoding.EncodeToString(der)
	submitKey := func(token string) {
		t.Helper()
		digest := sha256.Sum256([]byte("amp-mcp-gateway local relay v1\npair\nhttp://localhost\n" + token))
		sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
		body, _ := json.Marshal(map[string]string{"public_key": public, "signature": base64.StdEncoding.EncodeToString(sig)})
		r := httptest.NewRequest("POST", "/relay/pair/"+token, bytes.NewReader(body))
		r.SetPathValue("token", token)
		w := httptest.NewRecorder()
		m.ServeRelayPair(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("device pairing = %d %s", w.Code, w.Body)
		}
	}
	submitKey(pairing.Token)
	code := upstream.RelayCode(public)
	if settings := formRequest(h, cookie, "GET", "/integrations/devices/device", nil).Body.String(); !strings.Contains(settings, code) || !strings.Contains(settings, "Approve device") {
		t.Fatal("settings page does not ask the owner to compare the device's code")
	}

	if w := formRequest(h, cookie, "POST", "/integrations/devices/device/approve", url.Values{"code": {"0000-0000"}}); w.Code != http.StatusConflict {
		t.Fatalf("approving an unshown code = %d, want 409", w.Code)
	}
	if relayKey(g) != "" {
		t.Fatal("pinned a key the owner did not approve")
	}
	if w := formRequest(h, cookie, "POST", "/integrations/devices/device/pair", nil); w.Code != http.StatusSeeOther {
		t.Fatal("could not restart pairing")
	}
	pairing, _ = m.PendingRelayPairing("device")
	submitKey(pairing.Token)
	// A save refused while a call runs must leave the pairing to approve again.
	g.mu.Lock()
	g.tools["device.read"] = Tool{ID: "device.read", Connection: "device", Name: "read", Policy: "allow", InputSchema: schema}
	g.mu.Unlock()
	in.RequestID = "running-during-approval"
	if _, err := g.submit(agentCtx(t, g), in); err != nil {
		t.Fatal(err)
	}
	running, err := s.Claim(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if w := formRequest(h, cookie, "POST", "/integrations/devices/device/approve", url.Values{"code": {code}}); w.Code != http.StatusConflict {
		t.Fatalf("approve during a running call = %d, want 409", w.Code)
	}
	if view, _ := m.PendingRelayPairing("device"); view.Code != code {
		t.Fatal("a failed save consumed the pairing")
	}
	if err := s.Finish(t.Context(), running, store.OperationUnknown, nil); err != nil {
		t.Fatal(err)
	}
	if w := formRequest(h, cookie, "POST", "/integrations/devices/device/approve", url.Values{"code": {code}}); w.Code != http.StatusSeeOther {
		t.Fatalf("approve = %d %s", w.Code, w.Body)
	}
	if _, ok := m.PendingRelayPairing("device"); ok {
		t.Fatal("an approved pairing stayed open")
	}
	if relayKey(g) != public {
		t.Fatal("approved key was not pinned")
	}
	if settings := formRequest(h, cookie, "GET", "/integrations/devices/device", nil); !strings.Contains(settings.Body.String(), "Permissions saved") {
		t.Fatal("paired device with existing tools prompted to repeat setup")
	}
	// A new device key is new authority: requests queued before it never run on it.
	if o, _ := s.Get(t.Context(), queued.ID); o.Status != store.OperationDenied {
		t.Fatalf("queued request after pairing = %s, want denied", o.Status)
	}

	// One device key serves one connection.
	g.mu.Lock()
	next := g.catalogue()
	next.Connections = append(next.Connections, upstream.Connection{ID: "other", Relay: &upstream.RelayConfig{}})
	err = g.saveCatalogue(t.Context(), next)
	g.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	formRequest(h, cookie, "POST", "/integrations/devices/other/pair", nil)
	pairing, _ = m.PendingRelayPairing("other")
	submitKey(pairing.Token)
	if w := formRequest(h, cookie, "POST", "/integrations/devices/other/approve", url.Values{"code": {code}}); w.Code != http.StatusConflict {
		t.Fatalf("pinning a key twice = %d, want 409", w.Code)
	}

	if w := formRequest(h, cookie, "POST", "/integrations/devices/device/revoke", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("revoke = %d", w.Code)
	}
	if relayKey(g) != "" {
		t.Fatal("revoked key is still pinned")
	}
	if settings := formRequest(h, cookie, "GET", "/integrations/devices/device", nil).Body.String(); !strings.Contains(settings, "No device is paired.") {
		t.Fatal("settings page still shows a paired device")
	}
	if w := formRequest(h, cookie, "POST", "/integrations/devices/other/approve", url.Values{"code": {code}}); w.Code != http.StatusSeeOther {
		t.Fatalf("pairing after revocation = %d", w.Code)
	}
	if settings := formRequest(h, cookie, "GET", "/integrations/devices/other", nil); !strings.Contains(settings.Body.String(), "Set up tools") || strings.Contains(settings.Body.String(), "Permissions saved") {
		t.Fatal("pairing alone must not indicate that permissions are saved")
	}
}

func relayKey(g *Gateway) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, c := range g.cfg.Connections {
		if c.ID == "device" {
			return c.Relay.PublicKey
		}
	}
	return ""
}

// Devices are added under Integrations, not as a kind of remote MCP server,
// and appear under Connections for tool review.
func TestRelayDevicesAreAddedUnderIntegrations(t *testing.T) {
	g, s, _ := fixture(t)
	m, err := upstream.New(g.cfg.BaseURL, g.cfg.UpstreamConnections(), s)
	if err != nil {
		t.Fatal(err)
	}
	h, cookie := adminUI(t, g, m)
	if w := formRequest(h, cookie, "POST", "/connections", url.Values{"id": {"laptop"}, "auth": {"relay"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("Add MCP accepted a relay connection: %d", w.Code)
	}
	if w := formRequest(h, cookie, "POST", "/integrations/devices", url.Values{"id": {"notes"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("reused connection name = %d, want 400", w.Code)
	}
	if w := formRequest(h, cookie, "POST", "/integrations/devices", url.Values{"id": {"laptop"}, "account": {"Work Mac"}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/integrations/devices/laptop" {
		t.Fatalf("add device = %d %s", w.Code, w.Header().Get("Location"))
	}
	if !g.relayConnection("laptop") {
		t.Fatal("device was not saved as a relay connection")
	}
	if list := formRequest(h, cookie, "GET", "/integrations/devices", nil).Body.String(); !strings.Contains(list, "/integrations/devices/laptop") || !strings.Contains(list, "Not paired") {
		t.Fatal("devices page does not list the new device")
	}
	if list := formRequest(h, cookie, "GET", "/connections", nil).Body.String(); !strings.Contains(list, "laptop") || !strings.Contains(list, "Local relay") {
		t.Fatal("connections page does not list the device's connection")
	}
	if settings := formRequest(h, cookie, "GET", "/connections/laptop/settings", nil).Body.String(); !strings.Contains(settings, `href="/integrations/devices/laptop"`) {
		t.Fatal("connection settings do not link to the device")
	}
	if w := formRequest(h, cookie, "POST", "/connections/laptop/remove", url.Values{"confirm": {"remove"}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/integrations/devices" {
		t.Fatalf("remove device = %d %s, want back to the device list", w.Code, w.Header().Get("Location"))
	}
	if g.relayConnection("laptop") {
		t.Fatal("removed device is still a connection")
	}
}

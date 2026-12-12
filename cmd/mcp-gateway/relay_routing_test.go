package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"ampcode.com/lox/amp-mcp-gateway/internal/upstream"
)

func TestRelayConnectRoutesPinnedKeyBeforePendingSubmissions(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	public := base64.StdEncoding.EncodeToString(der)
	sum := sha256.Sum256(der)
	fingerprint := hex.EncodeToString(sum[:])
	manager := func(pinned string) *upstream.Manager {
		m, err := upstream.New("http://localhost", []upstream.Connection{{ID: "device", Relay: &upstream.RelayConfig{PublicKey: pinned}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	connect := func(r *accountRegistry) int {
		w := httptest.NewRecorder()
		r.relayConnect(w, httptest.NewRequest("GET", "/relay/connect?key="+fingerprint, nil))
		return w.Code
	}
	owner, other := manager(public), manager("")
	// The device also submits its key to another account, which never approves it.
	pairing, err := other.StartRelayPairing("device")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("amp-mcp-gateway local relay v1\npair\nhttp://localhost\n" + pairing.Token))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
	body, _ := json.Marshal(map[string]string{"public_key": public, "signature": base64.StdEncoding.EncodeToString(sig)})
	req := httptest.NewRequest("POST", "/relay/pair/"+pairing.Token, bytes.NewReader(body))
	req.SetPathValue("token", pairing.Token)
	w := httptest.NewRecorder()
	other.ServeRelayPair(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("pair = %d", w.Code)
	}

	pendingOnly := &accountRegistry{users: map[string]*accountRuntime{"b": {upstream: other}}}
	if code := connect(pendingOnly); code != http.StatusForbidden {
		t.Fatalf("pending-only routing = %d, want the pending account's 403", code)
	}
	both := &accountRegistry{users: map[string]*accountRuntime{"a": {upstream: owner}, "b": {upstream: other}}}
	// Without WebSocket headers the owner's handler refuses the upgrade, which
	// shows the request reached the owner rather than the pending account.
	if code := connect(both); code == http.StatusForbidden || code == http.StatusConflict || code == http.StatusUnauthorized {
		t.Fatalf("pinned key routed away from its owner: %d", code)
	}
	twice := &accountRegistry{users: map[string]*accountRuntime{"a": {upstream: owner}, "c": {upstream: manager(public)}}}
	if code := connect(twice); code != http.StatusConflict {
		t.Fatalf("key pinned in two accounts = %d, want 409", code)
	}
	if code := connect(&accountRegistry{users: map[string]*accountRuntime{}}); code != http.StatusUnauthorized {
		t.Fatalf("unknown key = %d, want 401", code)
	}
}

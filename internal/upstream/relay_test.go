package upstream

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeCompanion is a device that speaks the relay protocol and serves MCP
// with the go-sdk server, one server session per gateway session.
type fakeCompanion struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	public string
	// started is signalled when a slow call reaches the device.
	started chan struct{}
	release chan struct{}
	// closed receives the error that ended the last served socket.
	closed chan error
}

func newFakeCompanion(t *testing.T) *fakeCompanion {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCompanion{t: t, key: key, public: base64.StdEncoding.EncodeToString(der), started: make(chan struct{}, 1), release: make(chan struct{}), closed: make(chan error, 1)}
}

func (f *fakeCompanion) sign(action, origin, value string) string {
	digest := sha256.Sum256(relayMessage(action, origin, value))
	sig, err := ecdsa.SignASN1(rand.Reader, f.key, digest[:])
	if err != nil {
		f.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func (f *fakeCompanion) fingerprint() string {
	_, der, _ := parseRelayKey(f.public)
	return relayFingerprint(der)
}

func (f *fakeCompanion) pair(origin, token, signedOrigin string) (int, map[string]string) {
	body, _ := json.Marshal(map[string]string{"public_key": f.public, "signature": f.sign("pair", signedOrigin, token)})
	resp, err := http.Post(origin+"/relay/pair/"+token, "application/json", bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (f *fakeCompanion) server() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "fake-companion", Version: "1"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "echo"}, func(_ context.Context, _ *mcp.CallToolRequest, in struct{ Text string }) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "echo:" + in.Text}}}, nil, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "slow"}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		f.started <- struct{}{}
		select {
		case <-f.release:
		case <-ctx.Done():
		}
		return &mcp.CallToolResult{}, nil, nil
	})
	return s
}

// connect dials the relay and serves until ctx ends or the gateway closes the
// socket. It returns the HTTP status when the gateway refuses the upgrade.
func (f *fakeCompanion) connect(ctx context.Context, origin string) (*websocket.Conn, int, error) {
	ws, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(origin, "http")+"/relay/connect?key="+f.fingerprint(), nil)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return nil, status, err
	}
	var challenge relayEnvelope
	if err := readJSON(ctx, ws, &challenge); err != nil {
		return nil, 0, err
	}
	hello, _ := json.Marshal(relayEnvelope{Type: "hello", Signature: f.sign("connect", challenge.Origin, challenge.Nonce)})
	if err := ws.Write(ctx, websocket.MessageText, hello); err != nil {
		return nil, 0, err
	}
	var ready relayEnvelope
	if err := readJSON(ctx, ws, &ready); err != nil || ready.Type != "ready" {
		return nil, 0, errors.New("relay did not become ready")
	}
	go f.serve(ctx, ws)
	return ws, 0, nil
}

func readJSON(ctx context.Context, ws *websocket.Conn, v any) error {
	_, data, err := ws.Read(ctx)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func (f *fakeCompanion) serve(ctx context.Context, ws *websocket.Conn) {
	server := f.server()
	var mu sync.Mutex
	sessions := map[string]mcp.Connection{}
	for {
		var envelope relayEnvelope
		if err := readJSON(ctx, ws, &envelope); err != nil {
			f.closed <- err
			return
		}
		mu.Lock()
		conn := sessions[envelope.Session]
		if conn == nil && !envelope.Close {
			serverSide, clientSide := mcp.NewInMemoryTransports()
			if _, err := server.Connect(ctx, serverSide, nil); err != nil {
				mu.Unlock()
				return
			}
			conn, _ = clientSide.Connect(ctx)
			sessions[envelope.Session] = conn
			go func(id string, conn mcp.Connection) {
				for {
					message, err := conn.Read(ctx)
					if err != nil {
						return
					}
					raw, _ := jsonrpc.EncodeMessage(message)
					out, _ := json.Marshal(relayEnvelope{Session: id, Message: raw})
					if ws.Write(ctx, websocket.MessageText, out) != nil {
						return
					}
				}
			}(envelope.Session, conn)
		}
		mu.Unlock()
		if envelope.Close {
			if conn != nil {
				conn.Close()
			}
			continue
		}
		message, err := jsonrpc.DecodeMessage(envelope.Message)
		if err != nil || conn.Write(ctx, message) != nil {
			return
		}
	}
}

type relayHarness struct {
	manager *Manager
	origin  string
}

func newRelayHarness(t *testing.T) *relayHarness {
	h := &relayHarness{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /relay/pair/{token}", func(w http.ResponseWriter, r *http.Request) { h.manager.ServeRelayPair(w, r) })
	mux.HandleFunc("GET /relay/connect", func(w http.ResponseWriter, r *http.Request) { h.manager.ServeRelayConnect(w, r) })
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	h.origin = server.URL
	h.manager = h.newManager(t, "")
	return h
}

func (h *relayHarness) newManager(t *testing.T, key string) *Manager {
	m, err := New(h.origin, []Connection{{ID: "device", Relay: &RelayConfig{PublicKey: key}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// pin installs key the way a dashboard save does.
func (h *relayHarness) pin(t *testing.T, key string) { h.manager.Install(h.newManager(t, key)) }

func (h *relayHarness) pairAndConnect(t *testing.T, ctx context.Context, f *fakeCompanion) *websocket.Conn {
	t.Helper()
	pairing, err := h.manager.StartRelayPairing("device")
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := f.pair(h.origin, pairing.Token, h.origin); status != 200 {
		t.Fatalf("pair status %d", status)
	}
	view, _ := h.manager.PendingRelayPairing("device")
	_, key, err := h.manager.RelayKeyForApproval("device", view.Code)
	if err != nil {
		t.Fatal(err)
	}
	h.pin(t, key)
	ws, status, err := f.connect(ctx, h.origin)
	if err != nil {
		t.Fatalf("connect: status %d: %v", status, err)
	}
	waitFor(t, func() bool { return h.manager.RelayConnected("device") })
	return ws
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRelayPairsAndCallsThroughDevice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := newRelayHarness(t)
	f := newFakeCompanion(t)

	pairing, err := h.manager.StartRelayPairing("device")
	if err != nil {
		t.Fatal(err)
	}
	// A device that has submitted but is not yet approved cannot connect.
	status, out := f.pair(h.origin, pairing.Token, h.origin)
	if status != 200 || out["code"] != RelayCode(f.public) || out["connection"] != "device" {
		t.Fatalf("pair = %d %v", status, out)
	}
	if _, status, _ := f.connect(ctx, h.origin); status != http.StatusForbidden {
		t.Fatalf("pending connect status = %d, want 403", status)
	}
	// The pairing address is single-use: a second key cannot replace the first.
	if status, _ := newFakeCompanion(t).pair(h.origin, pairing.Token, h.origin); status != http.StatusGone {
		t.Fatalf("reused token status = %d, want 410", status)
	}
	view, ok := h.manager.PendingRelayPairing("device")
	if !ok || view.Code != RelayCode(f.public) {
		t.Fatalf("dashboard code = %q, want the device's %q", view.Code, RelayCode(f.public))
	}
	if _, _, err := h.manager.RelayKeyForApproval("device", "0000-0000"); err == nil {
		t.Fatal("approved a code the owner was not shown")
	}
	_, key, err := h.manager.RelayKeyForApproval("device", view.Code)
	if err != nil || key != f.public {
		t.Fatalf("RelayKeyForApproval = %q, %v", key, err)
	}
	h.pin(t, key)
	if _, status, err := f.connect(ctx, h.origin); err != nil {
		t.Fatalf("connect after approval: %d %v", status, err)
	}
	waitFor(t, func() bool { return h.manager.RelayConnected("device") })

	tools, err := h.manager.ListTools(ctx, "device")
	if err != nil || len(tools) != 2 {
		t.Fatalf("ListTools = %d tools, %v", len(tools), err)
	}
	result, err := h.manager.Call(ctx, "device", "echo", map[string]any{"Text": "hi"})
	if err != nil || result.Content[0].(*mcp.TextContent).Text != "echo:hi" {
		t.Fatalf("Call = %+v, %v", result, err)
	}
}

func TestRelayRejectsSignatureForAnotherGateway(t *testing.T) {
	h := newRelayHarness(t)
	f := newFakeCompanion(t)
	pairing, _ := h.manager.StartRelayPairing("device")
	if status, _ := f.pair(h.origin, pairing.Token, "https://other.example"); status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
	if view, _ := h.manager.PendingRelayPairing("device"); view.Code != "" {
		t.Fatal("recorded a key whose signature named another gateway")
	}
}

func TestRelayHandshakeRequiresPinnedKeySignature(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := newRelayHarness(t)
	f := newFakeCompanion(t)
	h.pin(t, f.public)
	impostor := newFakeCompanion(t)
	impostor.public = f.public // Claims the pinned key without holding it.
	if _, _, err := impostor.connect(ctx, h.origin); err == nil {
		t.Fatal("connected without the pinned private key")
	}
	if h.manager.RelayConnected("device") {
		t.Fatal("registered an unauthenticated socket")
	}
}

func TestRelayOfflineFailsWithoutReachingDevice(t *testing.T) {
	h := newRelayHarness(t)
	f := newFakeCompanion(t)
	h.pin(t, f.public)
	start := time.Now()
	_, err := h.manager.Call(context.Background(), "device", "echo", map[string]any{"Text": "hi"})
	var failure *Failure
	if !errors.As(err, &failure) || failure.Stage != "connect" || failure.Kind != "network" {
		t.Fatalf("err = %v, want a connect network failure", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("offline call waited instead of failing fast")
	}
}

func TestRelayDropMidCallFailsTheCall(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := newRelayHarness(t)
	f := newFakeCompanion(t)
	ws := h.pairAndConnect(t, ctx, f)
	errs := make(chan error, 1)
	go func() {
		_, err := h.manager.Call(ctx, "device", "slow", map[string]any{})
		errs <- err
	}()
	<-f.started // The call reached the device, so its outcome is now uncertain.
	ws.Close(websocket.StatusGoingAway, "paused")
	select {
	case err := <-errs:
		var failure *Failure
		if !errors.As(err, &failure) || failure.Stage != "request" {
			t.Fatalf("err = %v, want a request failure", err)
		}
	case <-ctx.Done():
		t.Fatal("call did not fail after the socket dropped")
	}
	waitFor(t, func() bool { return !h.manager.RelayConnected("device") })
}

func TestRelayRevocationClosesSocketAndBlocksReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := newRelayHarness(t)
	f := newFakeCompanion(t)
	h.pairAndConnect(t, ctx, f)
	h.pin(t, "") // Revoke.
	if err := <-f.closed; websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("live socket after revocation: %v", err)
	}
	if _, status, _ := f.connect(ctx, h.origin); status != http.StatusUnauthorized {
		t.Fatalf("reconnect status = %d, want 401", status)
	}
	if _, err := h.manager.Call(ctx, "device", "echo", map[string]any{}); err == nil {
		t.Fatal("call succeeded after revocation")
	}
}

// A signature made by the macOS companion (CryptoKit) for this fixed key.
// It pins the signed message format and code derivation shared by both sides.
func TestRelayAcceptsCompanionSignatureVector(t *testing.T) {
	const public = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUVw9brnjlrkE0/7Kf1T9zQzB6Ze/N13KUVrQpsO0A19FNr46UPMY+/mlR1kCoiFQK+8NV+CMU7LMClbxfZ+TVA=="
	const signature = "MEQCIHKNQCQmtyuZ+CxA3PrOm2fAUnrozgbT8sFF/N4YIgEgAiBtF5Uccpz0ob9fmzPi41nJdT1MfysDROkHxB0Vk1EYow=="
	key, _, err := parseRelayKey(public)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyRelaySignature(key, relayMessage("pair", "http://localhost", "vector-token"), signature) {
		t.Fatal("rejected the companion's signature")
	}
	if verifyRelaySignature(key, relayMessage("connect", "http://localhost", "vector-token"), signature) {
		t.Fatal("accepted a pairing signature as a connection signature")
	}
	if got := RelayCode(public); got != "F1D5-9449" {
		t.Fatalf("RelayCode = %q, want the companion's F1D5-9449", got)
	}
}

// Devices sign the origin from the pairing address in lower case, as URL
// parsers normalize it; a configured base URL in mixed case must still verify.
func TestRelayVerifiesCanonicalOrigin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := newRelayHarness(t)
	upper := strings.Replace(h.origin, "http://127.0.0.1", "HTTP://LOCALHOST", 1)
	m, err := New(upper, []Connection{{ID: "device", Relay: &RelayConfig{}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.manager = m
	f := newFakeCompanion(t)
	pairing, _ := h.manager.StartRelayPairing("device")
	lower := strings.ToLower(upper)
	if status, _ := f.pair(h.origin, pairing.Token, lower); status != 200 {
		t.Fatalf("pair with canonical origin = %d", status)
	}
	view, _ := h.manager.PendingRelayPairing("device")
	_, key, _ := h.manager.RelayKeyForApproval("device", view.Code)
	next, _ := New(upper, []Connection{{ID: "device", Relay: &RelayConfig{PublicKey: key}}}, nil)
	h.manager.Install(next)
	if _, status, err := f.connect(ctx, h.origin); err != nil {
		t.Fatalf("connect: %d %v", status, err)
	}
}

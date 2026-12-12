package upstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RelayConfig marks a connection served by a paired local companion. The
// companion dials out to the gateway over a WebSocket and serves MCP from its
// own machine, so it needs no listener or tunnel. PublicKey is the pinned
// P-256 key as base64 SPKI DER; empty means no device is paired.
type RelayConfig struct {
	PublicKey string `json:",omitempty"`
}

const (
	relayContext        = "amp-mcp-gateway local relay v1"
	relayPairingTTL     = 10 * time.Minute
	relayHandshake      = 10 * time.Second
	relayPingInterval   = 30 * time.Second
	relayMaxMessage     = 4 << 20
	relayMaxPairRequest = 8 << 10
)

// relayMessage is the exact byte string a companion signs. The action and
// gateway origin bind a signature to one purpose on one gateway.
func relayMessage(action, origin, value string) []byte {
	return []byte(relayContext + "\n" + action + "\n" + origin + "\n" + value)
}

// relayOrigin is the gateway origin devices sign for: the base URL's scheme
// and host in lower case, with any port as written. Devices derive the same
// string from the pairing address.
func (m *Manager) relayOrigin() string {
	u, err := url.Parse(m.baseURL)
	if err != nil {
		return m.baseURL
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	return strings.ToLower(u.Scheme) + "://" + host
}

func parseRelayKey(encoded string) (*ecdsa.PublicKey, []byte, error) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, nil, errors.New("invalid relay public key encoding")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	key, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, nil, errors.New("relay public key must be P-256")
	}
	return key, der, nil
}

func verifyRelaySignature(key *ecdsa.PublicKey, message []byte, signature string) bool {
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(message)
	return ecdsa.VerifyASN1(key, digest[:], sig)
}

func relayFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// RelayCode is the short code the owner compares between the dashboard and
// the companion before approving its key. Both derive it from the public key.
func RelayCode(publicKey string) string {
	_, der, err := parseRelayKey(publicKey)
	if err != nil {
		return ""
	}
	code := strings.ToUpper(relayFingerprint(der)[:8])
	return code[:4] + "-" + code[4:]
}

type relayPairing struct {
	// The exact connection instance that started pairing; a replaced or
	// removed connection never accepts its key.
	connection *managedConnection
	token      string
	expires    time.Time
	publicKey  string // Set once, by the companion that used the token.
}

// RelayPairing is the presentation-safe state of a connection's pairing.
type RelayPairing struct {
	Token   string
	Expires time.Time
	// Code is empty until a companion submits its key.
	Code string
}

// StartRelayPairing issues a single-use pairing token for a relay connection,
// replacing any earlier one. It changes nothing until the owner approves.
func (m *Manager) StartRelayPairing(id string) (RelayPairing, error) {
	c, ok := m.connection(id)
	if !ok || c.config.Relay == nil {
		return RelayPairing{}, errors.New("unknown relay connection")
	}
	token, err := randomString(32)
	if err != nil {
		return RelayPairing{}, err
	}
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	m.pruneRelayPairings(id)
	p := &relayPairing{connection: c, token: token, expires: time.Now().Add(relayPairingTTL)}
	m.pairings[token] = p
	return RelayPairing{Token: token, Expires: p.expires}, nil
}

// CancelRelayPairing discards a connection's pending pairing.
func (m *Manager) CancelRelayPairing(id string) {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	m.pruneRelayPairings(id)
}

// Caller holds relayMu. Removes id's pairings ("" for none), expired ones,
// and those whose connection was replaced, such as by approving the key.
func (m *Manager) pruneRelayPairings(id string) {
	now := time.Now()
	for token, p := range m.pairings {
		current, ok := m.connection(p.connection.config.ID)
		if p.connection.config.ID == id || now.After(p.expires) || !ok || current != p.connection {
			delete(m.pairings, token)
		}
	}
}

// Caller holds relayMu.
func (m *Manager) currentPairing(id string) *relayPairing {
	m.pruneRelayPairings("")
	for _, p := range m.pairings {
		if p.connection.config.ID == id {
			return p
		}
	}
	return nil
}

// PendingRelayPairing returns id's unexpired pairing, if any.
func (m *Manager) PendingRelayPairing(id string) (RelayPairing, bool) {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	p := m.currentPairing(id)
	if p == nil {
		return RelayPairing{}, false
	}
	return RelayPairing{Token: p.token, Expires: p.expires, Code: RelayCode(p.publicKey)}, true
}

// RelayKeyForApproval returns the pairing token and the key id's device
// submitted when its code matches the one the owner was shown. The caller
// pins the key by saving the catalogue, then ends that exact pairing with
// EndRelayPairing, so a failed save leaves it for another attempt.
func (m *Manager) RelayKeyForApproval(id, code string) (string, string, error) {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	p := m.currentPairing(id)
	if p == nil || p.publicKey == "" {
		return "", "", errors.New("no device is waiting for approval; start pairing again")
	}
	if RelayCode(p.publicKey) != code {
		return "", "", errors.New("the device's code changed; compare the new code before approving")
	}
	return p.token, p.publicKey, nil
}

// EndRelayPairing discards one pairing by its token.
func (m *Manager) EndRelayPairing(token string) {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	delete(m.pairings, token)
}

// RelayKeyFingerprint returns the routing fingerprint of a valid key.
func RelayKeyFingerprint(publicKey string) string {
	_, der, err := parseRelayKey(publicKey)
	if err != nil {
		return ""
	}
	return relayFingerprint(der)
}

// OwnsRelayPairing, PinsRelayKey and AwaitsRelayKey route unauthenticated
// companion requests to an account. They grant nothing: the handlers verify
// signatures.
func (m *Manager) OwnsRelayPairing(token string) bool {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	m.pruneRelayPairings("")
	_, ok := m.pairings[token]
	return ok
}

func (m *Manager) PinsRelayKey(fingerprint string) bool {
	c, _ := m.relayByFingerprint(fingerprint)
	return c != nil
}

func (m *Manager) AwaitsRelayKey(fingerprint string) bool {
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	return m.pendingFingerprint(fingerprint)
}

// Caller holds relayMu.
func (m *Manager) pendingFingerprint(fingerprint string) bool {
	m.pruneRelayPairings("")
	for _, p := range m.pairings {
		if _, der, err := parseRelayKey(p.publicKey); err == nil && relayFingerprint(der) == fingerprint {
			return true
		}
	}
	return false
}

func (m *Manager) relayByFingerprint(fingerprint string) (*managedConnection, *ecdsa.PublicKey) {
	m.connMu.RLock()
	defer m.connMu.RUnlock()
	for _, c := range m.conns {
		if c.config.Relay == nil || c.config.Relay.PublicKey == "" {
			continue
		}
		key, der, err := parseRelayKey(c.config.Relay.PublicKey)
		if err == nil && relayFingerprint(der) == fingerprint {
			return c, key
		}
	}
	return nil, nil
}

// RelayConnected reports whether id's paired device has a live socket.
func (m *Manager) RelayConnected(id string) bool {
	c, ok := m.connection(id)
	if !ok {
		return false
	}
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	return c.socket != nil
}

func writeRelayError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": message})
}

// ServeRelayPair accepts a companion's public key for a pairing token. The
// signature proves the companion holds the private key; the owner then
// compares the code and approves on the dashboard.
func (m *Manager) ServeRelayPair(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PublicKey string `json:"public_key"`
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, relayMaxPairRequest)).Decode(&in); err != nil {
		writeRelayError(w, http.StatusBadRequest, "invalid_request", "Invalid pairing request.")
		return
	}
	key, der, err := parseRelayKey(in.PublicKey)
	if err != nil {
		writeRelayError(w, http.StatusBadRequest, "invalid_key", err.Error())
		return
	}
	in.PublicKey = base64.StdEncoding.EncodeToString(der) // One encoding per key.
	token := r.PathValue("token")
	if !verifyRelaySignature(key, relayMessage("pair", m.relayOrigin(), token), in.Signature) {
		writeRelayError(w, http.StatusUnauthorized, "invalid_signature", "The pairing signature does not match this gateway.")
		return
	}
	m.relayMu.Lock()
	defer m.relayMu.Unlock()
	m.pruneRelayPairings("")
	p := m.pairings[token]
	if p == nil || p.publicKey != "" {
		writeRelayError(w, http.StatusGone, "pairing_unavailable", "This pairing address expired or was already used. Start pairing again on the dashboard.")
		return
	}
	p.publicKey = in.PublicKey
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"connection": p.connection.config.ID, "code": RelayCode(in.PublicKey)})
}

type relayEnvelope struct {
	Type       string          `json:"type,omitempty"`
	Nonce      string          `json:"nonce,omitempty"`
	Origin     string          `json:"origin,omitempty"`
	Signature  string          `json:"signature,omitempty"`
	Connection string          `json:"connection,omitempty"`
	Session    string          `json:"session,omitempty"`
	Message    json.RawMessage `json:"message,omitempty"`
	Close      bool            `json:"close,omitempty"`
}

// ServeRelayConnect upgrades a paired companion's connection after it signs a
// fresh challenge with its pinned key. Only the newest socket per connection
// stays open. Revoking or replacing the key closes it.
func (m *Manager) ServeRelayConnect(w http.ResponseWriter, r *http.Request) {
	fingerprint := r.URL.Query().Get("key")
	c, key := m.relayByFingerprint(fingerprint)
	if c == nil {
		m.relayMu.Lock()
		pending := m.pendingFingerprint(fingerprint)
		m.relayMu.Unlock()
		if pending {
			writeRelayError(w, http.StatusForbidden, "pairing_pending", "Approve this device on the gateway dashboard.")
			return
		}
		writeRelayError(w, http.StatusUnauthorized, "unknown_key", "This device is not paired. It may have been revoked.")
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(relayMaxMessage)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nonce, err := randomString(32)
	if err != nil {
		ws.Close(websocket.StatusInternalError, "")
		return
	}
	handshake, done := context.WithTimeout(ctx, relayHandshake)
	hello, err := relayHandshakeRead(handshake, ws, relayEnvelope{Type: "challenge", Nonce: nonce, Origin: m.relayOrigin()})
	done()
	if err != nil || hello.Type != "hello" || !verifyRelaySignature(key, relayMessage("connect", m.relayOrigin(), nonce), hello.Signature) {
		ws.Close(websocket.StatusPolicyViolation, "authentication failed")
		return
	}
	// Send ready before publishing the socket, so no session frame can precede it.
	ready, _ := json.Marshal(relayEnvelope{Type: "ready", Connection: c.config.ID})
	handshake, done = context.WithTimeout(ctx, relayHandshake)
	err = ws.Write(handshake, websocket.MessageText, ready)
	done()
	if err != nil {
		ws.Close(websocket.StatusGoingAway, "")
		return
	}
	s := &relaySocket{ws: ws, sessions: map[string]*relaySession{}, done: make(chan struct{})}
	m.relayMu.Lock()
	if current, ok := m.connection(c.config.ID); !ok || current != c {
		m.relayMu.Unlock() // Revoked or replaced during the handshake.
		ws.Close(websocket.StatusPolicyViolation, "revoked")
		return
	}
	previous := c.socket
	c.socket = s
	m.relayMu.Unlock()
	if previous != nil {
		previous.close(websocket.StatusPolicyViolation, "replaced by a newer connection")
	}
	go s.ping(ctx)
	s.read(ctx)
	m.relayMu.Lock()
	if c.socket == s {
		c.socket = nil
	}
	m.relayMu.Unlock()
	s.close(websocket.StatusNormalClosure, "")
}

func relayHandshakeRead(ctx context.Context, ws *websocket.Conn, challenge relayEnvelope) (relayEnvelope, error) {
	raw, _ := json.Marshal(challenge)
	if err := ws.Write(ctx, websocket.MessageText, raw); err != nil {
		return relayEnvelope{}, err
	}
	_, data, err := ws.Read(ctx)
	if err != nil {
		return relayEnvelope{}, err
	}
	var hello relayEnvelope
	err = json.Unmarshal(data, &hello)
	return hello, err
}

// relaySocket multiplexes MCP sessions over one companion WebSocket. Each
// gateway session has its own ID, so the companion keeps per-session state.
type relaySocket struct {
	ws       *websocket.Conn
	mu       sync.Mutex
	sessions map[string]*relaySession
	done     chan struct{}
	once     sync.Once
}

func (s *relaySocket) read(ctx context.Context) {
	for {
		_, data, err := s.ws.Read(ctx)
		if err != nil {
			return
		}
		var envelope relayEnvelope
		if json.Unmarshal(data, &envelope) != nil {
			return
		}
		s.mu.Lock()
		session := s.sessions[envelope.Session]
		s.mu.Unlock()
		if session == nil {
			continue // Late reply for a session the gateway already closed.
		}
		if envelope.Close {
			session.end()
			continue
		}
		message, err := jsonrpc.DecodeMessage(envelope.Message)
		if err != nil {
			return
		}
		select {
		case session.incoming <- message:
		case <-session.done:
		case <-s.done:
			return
		}
	}
}

func (s *relaySocket) ping(ctx context.Context) {
	ticker := time.NewTicker(relayPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(ctx, relayHandshake)
			err := s.ws.Ping(pingCtx)
			cancel()
			if err != nil {
				s.close(websocket.StatusGoingAway, "ping timeout")
				return
			}
		}
	}
}

// close ends the socket and every session on it. A session waiting for a
// reply then fails, and the caller records the outcome as unknown.
func (s *relaySocket) close(code websocket.StatusCode, reason string) {
	s.once.Do(func() {
		close(s.done)
		s.ws.Close(code, reason)
	})
}

func (s *relaySocket) open() (*relaySession, error) {
	id, err := randomString(16)
	if err != nil {
		return nil, err
	}
	session := &relaySession{id: id, socket: s, incoming: make(chan jsonrpc.Message, 16), done: make(chan struct{})}
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return nil, errRelayOffline
	default:
	}
	s.sessions[id] = session
	return session, nil
}

// relayError is a network failure: the call may or may not have reached the device.
type relayError string

func (e relayError) Error() string   { return string(e) }
func (e relayError) Timeout() bool   { return false }
func (e relayError) Temporary() bool { return false }

const (
	errRelayOffline      = relayError("relay device is not connected")
	errRelayDisconnected = relayError("relay device disconnected")
)

type relayTransport struct {
	manager    *Manager
	connection *managedConnection
}

func (t relayTransport) Connect(context.Context) (mcp.Connection, error) {
	t.manager.relayMu.Lock()
	socket := t.connection.socket
	t.manager.relayMu.Unlock()
	if socket == nil {
		return nil, errRelayOffline
	}
	return socket.open()
}

// relaySession is one MCP client session over a relay socket.
type relaySession struct {
	id       string
	socket   *relaySocket
	incoming chan jsonrpc.Message
	done     chan struct{}
	once     sync.Once
}

func (s *relaySession) Read(ctx context.Context) (jsonrpc.Message, error) {
	select {
	case message := <-s.incoming:
		return message, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, io.EOF
	case <-s.socket.done:
		return nil, errRelayDisconnected
	}
}

func (s *relaySession) Write(ctx context.Context, message jsonrpc.Message) error {
	raw, err := jsonrpc.EncodeMessage(message)
	if err != nil {
		return err
	}
	return s.send(ctx, relayEnvelope{Session: s.id, Message: raw})
}

func (s *relaySession) send(ctx context.Context, envelope relayEnvelope) error {
	select {
	case <-s.socket.done:
		return errRelayDisconnected
	case <-s.done:
		return io.ErrClosedPipe
	default:
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	if err := s.socket.ws.Write(ctx, websocket.MessageText, raw); err != nil {
		return errRelayDisconnected
	}
	return nil
}

// end detaches the session locally without notifying the device.
func (s *relaySession) end() bool {
	ended := false
	s.once.Do(func() {
		ended = true
		s.socket.mu.Lock()
		delete(s.socket.sessions, s.id)
		s.socket.mu.Unlock()
		close(s.done)
	})
	return ended
}

func (s *relaySession) Close() error {
	if s.end() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		raw, _ := json.Marshal(relayEnvelope{Session: s.id, Close: true})
		_ = s.socket.ws.Write(ctx, websocket.MessageText, raw)
	}
	return nil
}

func (s *relaySession) SessionID() string { return "" }

// withRelaySession runs fn on a fresh MCP session over the paired device's
// socket. Without a live socket it fails before anything reaches the device.
func (m *Manager) withRelaySession(ctx context.Context, c *managedConnection, fn func(*mcp.ClientSession) error) error {
	client := mcp.NewClient(&mcp.Implementation{Name: "amp-mcp-gateway", Version: "1"}, nil)
	session, err := client.Connect(ctx, relayTransport{manager: m, connection: c}, nil)
	if err != nil {
		return failure("connect", err, 0)
	}
	defer session.Close()
	if err := fn(session); err != nil {
		return failure("request", err, 0)
	}
	return nil
}

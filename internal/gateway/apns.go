package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type apnsSender struct {
	client http.Client
	signer jose.Signer
	teamID string

	mu       sync.Mutex
	provider string
	issued   time.Time
}

// APNs limits provider-token changes per HTTP/2 connection. All accounts
// use the same signing key and transport, but keep device tokens separate.
var deploymentAPNS = sync.OnceValue(func() *apnsSender {
	sender, err := newAPNS()
	if err != nil {
		slog.Warn("iPhone notifications disabled", "error", err)
	}
	return sender
})

func newAPNS() (*apnsSender, error) {
	raw := strings.TrimSpace(os.Getenv("GATEWAY_APNS_KEY"))
	keyID := strings.TrimSpace(os.Getenv("GATEWAY_APNS_KEY_ID"))
	teamID := strings.TrimSpace(os.Getenv("GATEWAY_APNS_TEAM_ID"))
	if raw == "" && keyID == "" && teamID == "" {
		return nil, nil
	}
	if raw == "" || keyID == "" || teamID == "" {
		return nil, errors.New("set GATEWAY_APNS_KEY, GATEWAY_APNS_KEY_ID and GATEWAY_APNS_TEAM_ID together")
	}
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errors.New("GATEWAY_APNS_KEY must be a PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("GATEWAY_APNS_KEY must be a PKCS#8 P-256 signing key")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", keyID))
	if err != nil {
		return nil, errors.New("cannot initialize APNs signer")
	}
	return &apnsSender{
		client: http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		signer: signer,
		teamID: teamID,
	}, nil
}

func (s *apnsSender) providerToken() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	// APNs limits refreshes to once per 20 minutes and rejects tokens after an hour.
	if now.Sub(s.issued) < 50*time.Minute {
		return s.provider, nil
	}
	token, err := jwt.Signed(s.signer).Claims(jwt.Claims{Issuer: s.teamID, IssuedAt: jwt.NewNumericDate(now)}).Serialize()
	if err != nil {
		return "", errors.New("cannot sign APNs provider token")
	}
	s.provider, s.issued = token, now
	return token, nil
}

var apnsDeviceToken = regexp.MustCompile(`^([0-9a-f]{2})+$`)

func (s *apnsSender) send(ctx context.Context, token string, expires int64) error {
	return s.post(ctx, token, expires, "alert", map[string]any{"aps": map[string]any{"alert": approvalAlert}})
}

const approvalAlert = "An approval is waiting in your inbox."

func (s *apnsSender) post(ctx context.Context, token string, expires int64, kind string, payload map[string]any) error {
	if !apnsDeviceToken.MatchString(token) {
		return errors.New("invalid APNs device token")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.push.apple.com/3/device/"+token, bytes.NewReader(body))
	if err != nil {
		return errors.New("cannot create APNs request")
	}
	provider, err := s.providerToken()
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "bearer "+provider)
	req.Header.Set("Content-Type", "application/json")
	if aps, ok := payload["aps"].(map[string]any); ok {
		if group, ok := aps["thread-id"].(string); ok {
			req.Header.Set("apns-collapse-id", group)
		}
	}
	topic := "cc.ljd.gateway"
	if kind == "liveactivity" {
		topic += ".push-type.liveactivity"
		req.Header.Set("apns-priority", "10")
	}
	req.Header.Set("apns-topic", topic)
	req.Header.Set("apns-push-type", kind)
	req.Header.Set("apns-expiration", strconv.FormatInt(expires, 10))
	resp, err := s.client.Do(req)
	if err != nil {
		// net/http includes the device token in the request URL on errors.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("APNs request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("APNs returned HTTP %d", resp.StatusCode)
	}
	return nil
}

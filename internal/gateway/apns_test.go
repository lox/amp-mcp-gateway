package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type apnsTransport func(*http.Request) (*http.Response, error)

func (f apnsTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAPNSConfiguration(t *testing.T) {
	t.Setenv("GATEWAY_APNS_KEY", "")
	t.Setenv("GATEWAY_APNS_KEY_ID", "")
	t.Setenv("GATEWAY_APNS_TEAM_ID", "")
	if s, err := newAPNS(); s != nil || err != nil {
		t.Fatal("empty configuration should disable push")
	}
	t.Setenv("GATEWAY_APNS_TEAM_ID", "team")
	if _, err := newAPNS(); err == nil {
		t.Fatal("accepted partial configuration")
	}
	t.Setenv("GATEWAY_APNS_KEY_ID", "key")
	t.Setenv("GATEWAY_APNS_KEY", "invalid-private-key")
	if _, err := newAPNS(); err == nil || strings.Contains(err.Error(), "invalid-private-key") {
		t.Fatal("expected a safe configuration error")
	}
}

func testAPNS(t *testing.T) (*apnsSender, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_APNS_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	t.Setenv("GATEWAY_APNS_KEY_ID", "key")
	t.Setenv("GATEWAY_APNS_TEAM_ID", "team")
	s, err := newAPNS()
	if err != nil {
		t.Fatal(err)
	}
	return s, &key.PublicKey
}

func TestAPNSAlert(t *testing.T) {
	s, public := testAPNS(t)
	device := strings.Repeat("ab", 32)
	synctest.Test(t, func(t *testing.T) {
		var tokens []string
		s.client.Transport = apnsTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			if r.Method != "POST" || r.URL.String() != "https://api.push.apple.com/3/device/"+device ||
				r.Header.Get("apns-topic") != "cc.ljd.gateway" || r.Header.Get("apns-push-type") != "alert" || r.Header.Get("apns-expiration") != "2000000000" {
				t.Fatal("wrong APNs destination or alert headers")
			}
			var payload map[string]any
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(payload, map[string]any{"aps": map[string]any{"alert": "An approval is waiting in your inbox."}}) {
				t.Fatal("expected only the generic inbox alert")
			}
			raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "bearer ")
			token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
			var claims jwt.Claims
			if !ok || err != nil || token.Headers[0].KeyID != "key" || token.Claims(public, &claims) != nil {
				t.Fatal("invalid provider JWT")
			}
			if claims.Issuer != "team" || claims.IssuedAt == nil || claims.IssuedAt.Time().After(time.Now()) || time.Since(claims.IssuedAt.Time()) >= time.Hour {
				t.Fatal("wrong issuer or issue time")
			}
			tokens = append(tokens, raw)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})
		for _, delay := range []time.Duration{0, 19 * time.Minute, 41 * time.Minute} {
			time.Sleep(delay)
			if err := s.send(t.Context(), device, 2000000000); err != nil {
				t.Fatal(err)
			}
		}
		if len(tokens) != 3 || tokens[0] != tokens[1] || tokens[1] == tokens[2] {
			t.Fatal("expected reuse within 20 minutes and renewal by one hour")
		}
	})
}

func TestAPNSFailures(t *testing.T) {
	s, _ := testAPNS(t)
	device := strings.Repeat("ab", 32)
	calls := 0
	s.client.Transport = apnsTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		calls++
		if calls == 1 {
			return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"/redirect"}}, Body: http.NoBody}, nil
		}
		return nil, errors.New(r.Header.Get("Authorization"))
	})
	if err := s.send(t.Context(), device+"/other", 0); err == nil || calls != 0 {
		t.Fatal("invalid device path reached transport")
	}
	for i := 1; i <= 2; i++ {
		err := s.send(t.Context(), device, 0)
		if calls != i || err == nil || strings.Contains(err.Error(), device) || strings.Contains(err.Error(), "bearer") {
			t.Fatal("expected one request and a sanitized error")
		}
	}
}

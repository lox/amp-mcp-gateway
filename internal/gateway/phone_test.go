package gateway

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
)

func TestPhoneReceiptPreservesCompactNestedArguments(t *testing.T) {
	const number = "9007199254740993.00"
	var value any = json.Number(number)
	for range 100 {
		value = []any{value}
	}
	want := `{"items":` + strings.Repeat("[", 100) + number + strings.Repeat("]", 100) + `}`
	got := newPhoneReceipt(store.Operation{Arguments: map[string]any{"items": value}}).Arguments
	if got != want {
		t.Fatalf("expected exact compact JSON (%d bytes), got %d bytes", len(want), len(got))
	}
}

// A read key must never authorise dispatch. Only the reviewed operation may
// run, once, and the existing watch must observe its durable result.
func TestPhoneApproval(t *testing.T) {
	g, s, b := fixture(t)
	ctx := agentCtx(t, g)
	o, err := g.submit(ctx, input("phone-test-001", "keep private"))
	if err != nil {
		t.Fatal(err)
	}
	tag := strings.Repeat("a", 64)
	if err := s.WatchOperation(ctx, o, []byte("https://ampcode.com/api/plugin-triggers/webhooks/"+strings.Repeat("x", 43)+"\n"+tag)); err != nil {
		t.Fatal(err)
	}
	delivered := make(chan bool, 1)
	g.watchTransport = watchTransport(func(r *http.Request) (*http.Response, error) {
		saved, err := s.Get(ctx, o.ID)
		delivered <- err == nil && saved.Status == "succeeded"
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	post := func(q phoneRequest, want int) []byte {
		t.Helper()
		raw, _ := json.Marshal(q)
		r := httptest.NewRequest("POST", "/phone", bytes.NewReader(raw))
		r.Header.Set("X-Gateway-Owner", "owner")
		w := httptest.NewRecorder()
		g.ServePhone(w, r)
		if w.Code != want {
			t.Fatalf("%s: got %d want %d", q.Action, w.Code, want)
		}
		return w.Body.Bytes()
	}
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	read, sign := key(), key()
	pub, _ := read.PublicKey.Bytes()
	approval, _ := sign.PublicKey.Bytes()
	g.pairing = &phonePair{Token: rand.Text(), Expires: time.Now().Add(time.Minute)}
	pair := phoneRequest{Action: "pair", Token: g.pairing.Token, Read: pub, Sign: approval}
	post(pair, 204)
	post(pair, 401)
	code := fmt.Sprintf("%x", sha256.Sum256(append(pub, approval...)))[:12]
	challenge := phoneRequest{Action: "challenge", Code: code}
	post(challenge, 401)
	if err := g.savePhone(ctx, g.pairing.Device, "owner"); err != nil {
		t.Fatal(err)
	}
	signed := func(action, id, digest string, k *ecdsa.PrivateKey) phoneRequest {
		var n struct{ Nonce string }
		if err := json.Unmarshal(post(challenge, 200), &n); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256([]byte(strings.Join([]string{"gateway-phone-v1", "http://localhost", "owner", code, n.Nonce, action, id, digest, ""}, "\n")))
		sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return phoneRequest{Code: code, Action: action, ID: id, Digest: digest, Nonce: n.Nonce, Signature: sig}
	}
	if list := string(post(signed("inbox", "", "", read), 200)); !strings.Contains(list, o.ID) || strings.Contains(list, "keep private") || !strings.Contains(list, fmt.Sprintf(`"created":%d`, o.Created)) {
		t.Fatal("bad inbox")
	}
	var receipt struct{ Digest, Arguments string }
	if err := json.Unmarshal(post(signed("receipt", o.ID, "", read), 200), &receipt); err != nil || !strings.Contains(receipt.Arguments, "keep private") {
		t.Fatal("missing arguments")
	}
	post(signed("approve", o.ID, receipt.Digest, read), 401)
	post(signed("approve", o.ID, "different", sign), 409)
	altered := signed("deny", o.ID, receipt.Digest, sign)
	altered.Action = "approve"
	post(altered, 401)
	if before, _ := s.Get(ctx, o.ID); before.Status != "pending" {
		t.Fatal("invalid decision consumed request")
	}
	runWorker(t, g)
	q := signed("approve", o.ID, receipt.Digest, sign)
	post(q, 200)
	post(q, 401)
	select {
	case ok := <-delivered:
		if !ok || b.calls.Load() != 1 {
			t.Fatal("expected one completed dispatch")
		}
		t.Log("one dispatch, watch delivered after succeeded")
	case <-time.After(4 * time.Second):
		t.Fatal("missing watch")
	}
	g.phoneMu.Lock()
	err = g.savePhone(ctx, nil, "owner")
	g.phoneMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	post(challenge, 401)
}

// The worker should send a generic alert for a new pending operation without
// deciding it, even if the caller repeats the same ID before the worker starts.
func TestPhonePushAfterCommit(t *testing.T) {
	g, s, _ := fixture(t)
	ctx := agentCtx(t, g)
	g.apns, _ = testAPNS(t)
	pushes := make(chan string, 3)
	g.apns.client.Transport = apnsTransport(func(r *http.Request) (*http.Response, error) {
		pushes <- r.URL.Path
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	g.phone = &phoneDevice{Token: "ab12"}
	for _, id := range []string{"phone-push-01", "phone-push-01"} {
		if _, err := g.submit(ctx, input(id, "first")); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.Pending()) != 1 {
		t.Fatal("expected one notification for repeated ID")
	}
	runWorker(t, g)
	select {
	case got := <-pushes:
		if got != "/3/device/ab12" {
			t.Fatal("wrong device")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no push")
	}
	if o, err := s.Get(ctx, "phone-push-01"); err != nil || o.Status != "pending" {
		t.Fatal("push changed approval")
	}
}

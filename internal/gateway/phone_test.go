package gateway

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
)

func TestApprovalUrgency(t *testing.T) {
	g, s, _ := fixture(t)
	ctx := agentCtx(t, g)
	in := input("approval-urgent", "draft")
	for _, bad := range [][2]string{{"critical", "incident"}, {"normal", "incident"}, {"time_sensitive", "   "}, {"time_sensitive", strings.Repeat("a", 201)}} {
		in.Urgency, in.UrgencyReason = bad[0], bad[1]
		if _, err := g.submit(ctx, in); err == nil {
			t.Fatal("accepted invalid urgency")
		}
	}
	in.Urgency, in.UrgencyReason = "time_sensitive", "Deadline in ten minutes"
	if _, err := g.submit(ctx, in); err != nil {
		t.Fatal(err)
	}
	o, err := s.Get(ctx, in.RequestID)
	if err != nil || o.Status != "pending" || newPhoneReceipt(o).UrgencyReason != in.UrgencyReason || len(o.Arguments) != 1 {
		t.Fatal("urgency changed dispatch or was lost")
	}
	in.UrgencyReason = "Different reason"
	if _, err := g.submit(ctx, in); err == nil {
		t.Fatal("allowed changing reason on retry")
	}
	in.Urgency, in.UrgencyReason = "normal", ""
	if _, err := g.submit(ctx, in); err == nil {
		t.Fatal("allowed changing urgency on retry")
	}
	in.RequestID = "approval-normal"
	if _, err := g.submit(ctx, in); err != nil {
		t.Fatal(err)
	}
	in.Urgency = ""
	if _, err := g.submit(ctx, in); err != nil {
		t.Fatal("omitted urgency must match normal", err)
	}
}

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
	signRequest := func(action, id, digest, token string, k *ecdsa.PrivateKey) phoneRequest {
		var n struct{ Nonce string }
		if err := json.Unmarshal(post(challenge, 200), &n); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256([]byte(strings.Join([]string{"gateway-phone-v1", "http://localhost", "owner", code, n.Nonce, action, id, digest, token}, "\n")))
		sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return phoneRequest{Code: code, Action: action, ID: id, Digest: digest, Token: token, Nonce: n.Nonce, Signature: sig}
	}
	signed := func(action, id, digest string, k *ecdsa.PrivateKey) phoneRequest {
		return signRequest(action, id, digest, "", k)
	}
	g.apns, _ = testAPNS(t)
	post(signRequest("alerts", "always", "bb", "aa", read), 204)
	g.phone = nil
	if err := g.initPhone(); err != nil || g.phone.TimeSensitive != "always" {
		t.Fatal("Time Sensitive preference did not survive reload")
	}
	post(signRequest("alerts", "requested", "bb", "aa", read), 204)
	post(signRequest("grouped", "requested", "bb", "aa", read), 204)
	if !g.phone.Grouped {
		t.Fatal("signed registration did not enable summaries")
	}
	post(signRequest("alerts", "never", "bb", "aa", read), 204)
	if g.phone.Grouped {
		t.Fatal("older clients cannot open summaries")
	}
	post(signRequest("alerts", "invalid", "bb", "aa", read), 400)
	if g.phone.TimeSensitive != "never" {
		t.Fatal("Time Sensitive stayed on after opt-out")
	}
	post(signRequest("activity", "old-session", "", "cc", read), 409)
	if !g.phone.Alerts || g.phone.StartToken != "bb" || g.phone.Token != "aa" || g.phone.UpdateToken != "" {
		t.Fatal("late activity token changed the registered destinations")
	}
	g.apns = nil
	if list := string(post(signed("inbox", "", "", read), 200)); !strings.Contains(list, o.ID) || strings.Contains(list, "keep private") || !strings.Contains(list, fmt.Sprintf(`"created":%d`, o.Created)) {
		t.Fatal("bad inbox")
	}
	var receipt struct{ Digest, Arguments string }
	if err := json.Unmarshal(post(signed("receipt", o.ID, "", read), 200), &receipt); err != nil || !strings.Contains(receipt.Arguments, "keep private") {
		t.Fatal("missing arguments")
	}
	// Tapping a delayed alert must still open this receipt, never a different pending request.
	ref := s.PhoneReference(code, o.ID)
	post(signed("notification", s.PhoneReference("other", o.ID), "", read), 404)
	post(signed("notification", ref+"x", "", read), 404)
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
	var resolved phoneReceipt
	if err := json.Unmarshal(post(signed("notification", ref, "", read), 200), &resolved); err != nil || resolved.ID != o.ID || resolved.Status != "succeeded" {
		t.Fatal("notification lost its original receipt")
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
	g.phone = &phoneDevice{phoneDelivery: phoneDelivery{Token: "ab12"}}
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

// Four approvals in one conversation and one in another need two alerts,
// not five identical banners or one alert that hides the second conversation.
func TestGroupedPhoneAlerts(t *testing.T) {
	g, s, _ := fixture(t)
	ctx := agentCtx(t, g)
	g.apns, _ = testAPNS(t)
	g.phone = &phoneDevice{Code: "paired", phoneDelivery: phoneDelivery{Token: "aaaa", Alerts: true, Grouped: true, TimeSensitive: "requested"}}
	type notice struct {
		Review string
		APS    struct {
			Alert   string
			Badge   int
			Thread  string `json:"thread-id"`
			Level   string `json:"interruption-level"`
			Refresh int    `json:"content-available"`
		}
		collapse string
	}
	pushes := make(chan notice, 16)
	g.apns.client.Transport = apnsTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		var p notice
		if json.Unmarshal(b, &p) != nil || bytes.Contains(b, []byte("private-")) || bytes.Contains(b, []byte("T-00000000")) {
			t.Error("invalid or identifying payload")
		}
		p.collapse = r.Header.Get("apns-collapse-id")
		pushes <- p
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	read := func() notice {
		t.Helper()
		select {
		case p := <-pushes:
			return p
		case <-time.After(3 * time.Second):
			t.Fatal("missing push")
			return notice{}
		}
	}
	for i := range 4 {
		in := input(fmt.Sprintf("private-operation-%d", i), "private-text")
		if i == 1 {
			in.Urgency, in.UrgencyReason = "time_sensitive", "private-reason"
		}
		if _, err := g.submit(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	other := demoIdentity(g.cfg.AmpUserID)
	other.ThreadID = "T-00000000-0000-0000-0000-000000000002"
	if _, err := g.submit(withAmpIdentity(ctx, other), input("private-other", "draft")); err != nil {
		t.Fatal(err)
	}
	runWorker(t, g)
	a, b := read(), read()
	if a.APS.Alert == "" {
		a, b = b, read()
	}
	if a.APS.Level != "time-sensitive" {
		a, b = b, a
	}
	if a.APS.Badge != 5 || a.APS.Level != "time-sensitive" || !strings.Contains(a.APS.Alert, "4 approvals") || b.APS.Alert != approvalAlert || b.APS.Level != "" {
		t.Fatal("expected an urgent summary and one normal alert")
	}
	if a.collapse == "" || len(a.collapse) > 64 || a.collapse != a.APS.Thread || b.collapse == "" || b.collapse != b.APS.Thread || a.collapse == b.collapse {
		t.Fatal("missing or shared collapse ID")
	}
	if id, err := s.ResolvePhoneReference("paired", b.Review); err != nil || id != "private-other" {
		t.Fatal("single alert lost its target")
	}
	if err := g.decide(ctx, "private-other", "browser", false, "", ""); err != nil {
		t.Fatal(err)
	}
	if p := read(); p.APS.Alert != "" || p.APS.Badge != 4 || p.APS.Refresh != 1 {
		t.Fatal("expected only a silent refresh after browser decision")
	}
	if _, err := g.submit(ctx, input("private-later", "draft")); err != nil {
		t.Fatal(err)
	}
	if p := read(); p.collapse != a.collapse || p.APS.Level != "" || !strings.Contains(p.APS.Alert, "5 approvals") {
		t.Fatal("same thread did not replace its previous summary")
	}
}

// The required Live Activity start alert replaces the first banner. If APNs
// rejects the start, the ordinary alert must still reach the device token.
func TestGroupedActivityStart(t *testing.T) {
	for _, status := range []int{200, 400} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			g, _, _ := fixture(t)
			ctx := agentCtx(t, g)
			g.apns, _ = testAPNS(t)
			g.phone = &phoneDevice{Code: "paired", phoneDelivery: phoneDelivery{Token: "aaaa", StartToken: "bbbb", Alerts: true, Grouped: true, TimeSensitive: "always"}}
			type push struct {
				APS struct {
					Alert any
					Event string
					Level string `json:"interruption-level"`
					Badge int
				}
			}
			messages := make(chan push, 8)
			g.apns.client.Transport = apnsTransport(func(r *http.Request) (*http.Response, error) {
				defer r.Body.Close()
				var p push
				if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
					t.Error(err)
				}
				messages <- p
				code := 200
				if p.APS.Event == "start" {
					code = status
				}
				return &http.Response{StatusCode: code, Body: http.NoBody}, nil
			})
			if _, err := g.submit(ctx, input("first-request", "draft")); err != nil {
				t.Fatal(err)
			}
			runWorker(t, g)
			select {
			case p := <-messages:
				if p.APS.Event != "start" || p.APS.Alert == nil || p.APS.Level != "time-sensitive" {
					t.Fatal("expected one interrupting Live Activity start")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("missing start")
			}
			select {
			case p := <-messages:
				if p.APS.Badge != 1 || (p.APS.Alert != nil) != (status != 200) {
					t.Fatal("expected badge only on success, banner on rejection")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("missing badge")
			}
		})
	}
}

// A burst still delivers both alerts. Only the first eligible alert can interrupt Focus.
func TestInterruptionModes(t *testing.T) {
	for _, tc := range []struct {
		mode              string
		urgent, interrupt bool
	}{
		{"never", true, false}, {"requested", false, false}, {"requested", true, true}, {"always", false, true},
	} {
		t.Run(fmt.Sprintf("%s/urgent=%t", tc.mode, tc.urgent), func(t *testing.T) {
			g, _, _ := fixture(t)
			ctx := agentCtx(t, g)
			g.apns, _ = testAPNS(t)
			g.phone = &phoneDevice{Code: "paired", phoneDelivery: phoneDelivery{Token: "aaaa", Alerts: true, TimeSensitive: tc.mode}}
			levels := make(chan string, 2)
			g.apns.client.Transport = apnsTransport(func(r *http.Request) (*http.Response, error) {
				defer r.Body.Close()
				var p struct {
					APS struct {
						Alert string
						Level string `json:"interruption-level"`
					}
				}
				if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
					t.Error(err)
				}
				if p.APS.Alert != "" {
					levels <- p.APS.Level
				}
				return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
			})
			runWorker(t, g)
			for i := range 2 {
				in := input(fmt.Sprintf("burst-test-%d", i), "draft")
				if tc.urgent {
					in.Urgency, in.UrgencyReason = "time_sensitive", "incident"
				}
				if _, err := g.submit(ctx, in); err != nil {
					t.Fatal(err)
				}
				select {
				case level := <-levels:
					if (level == "time-sensitive") != (i == 0 && tc.interrupt) {
						t.Fatalf("alert %d: unexpected level %q", i, level)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("missing alert")
				}
			}
		})
	}
}

// A browser decision must update the existing activity, not post another
// alert. Check the actual APNs destinations and payloads across the session.
func TestApprovalIndicators(t *testing.T) {
	g, s, _ := fixture(t)
	ctx := agentCtx(t, g)
	g.apns, _ = testAPNS(t)
	g.phone = &phoneDevice{Code: "paired", phoneDelivery: phoneDelivery{Token: "aaaa", Alerts: true, StartToken: "bbbb", TimeSensitive: "requested"}}
	type notification struct {
		Review string
		APS    struct {
			Badge      int
			Alert      any
			Level      string `json:"interruption-level"`
			Event      string
			Attributes struct{ Session string }
			State      struct {
				Count  int
				Urgent bool
			} `json:"content-state"`
			Timestamp int64
			Dismissal int64 `json:"dismissal-date"`
		}
		path, expiration string
	}
	pushes := make(chan notification, 16)
	g.apns.client.Transport = apnsTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		var p notification
		if err != nil || json.Unmarshal(b, &p) != nil || bytes.Contains(b, []byte("private-")) || bytes.Contains(b, []byte("private text")) || bytes.Contains(b, []byte(`"notes`)) {
			t.Error("invalid or identifying push")
		}
		if p.APS.Event != "" && (r.Header.Get("apns-topic") != "cc.ljd.gateway.push-type.liveactivity" || r.Header.Get("apns-push-type") != "liveactivity") {
			t.Error("wrong activity headers")
		}
		p.path = r.URL.Path
		p.expiration = r.Header.Get("apns-expiration")
		pushes <- p
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	var timestamp int64
	read := func(event, token string, count int) notification {
		t.Helper()
		select {
		case p := <-pushes:
			if p.path != "/3/device/"+token || p.APS.Event != event {
				t.Fatalf("unexpected destination or event, wanted %q got %q", event, p.APS.Event)
			}
			if event == "" {
				if p.APS.Badge != count {
					t.Fatalf("badge %d, want %d", p.APS.Badge, count)
				}
			} else {
				if p.APS.State.Count != count || p.APS.Timestamp <= timestamp {
					t.Fatal("stale activity state")
				}
				timestamp = p.APS.Timestamp
			}
			return p
		case <-time.After(3 * time.Second):
			t.Fatalf("missing %q push", event)
			return notification{}
		}
	}
	runWorker(t, g)
	read("", "aaaa", 0)
	for i, id := range []string{"private-request-1", "private-request-2"} {
		in := input(id, "private text")
		if i == 0 {
			in.Urgency, in.UrgencyReason = "time_sensitive", "private-reason"
		}
		o, err := g.submit(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		p := read("", "aaaa", i+1)
		want := o.Expires
		if i == 0 {
			want = o.Created + 3600
		}
		if p.expiration != fmt.Sprint(want) {
			t.Fatalf("alert expiration %s, want %d", p.expiration, want)
		}
		if got, err := s.ResolvePhoneReference("paired", p.Review); err != nil || got != id || p.APS.Alert != approvalAlert || (p.APS.Level == "time-sensitive") != (i == 0) {
			t.Fatal("wrong alert or reference")
		}
		if i == 0 {
			start := read("start", "bbbb", 1)
			g.phoneMu.Lock()
			d := *g.phone
			d.UpdateToken, d.TimeSensitive = "cccc", "never"
			err := g.savePhone(ctx, &d, "")
			g.phoneMu.Unlock()
			if err != nil || !start.APS.State.Urgent || d.ActivityID == "" || d.ActivityID != start.APS.Attributes.Session {
				t.Fatal("lost activity session")
			}
		}
		read("update", "cccc", i+1)
	}
	for i, id := range []string{"private-request-1", "private-request-2"} {
		if err := g.decide(ctx, id, "browser", false, "", ""); err != nil {
			t.Fatal(err)
		}
		if p := read("", "aaaa", 1-i); p.APS.Alert != nil || p.Review != "" {
			t.Fatal("decision replayed an alert")
		}
		if i == 0 {
			if read("update", "cccc", 1).APS.State.Urgent {
				t.Fatal("resolved priority remained on activity")
			}
		} else if p := read("end", "cccc", 0); p.APS.Dismissal == 0 || p.APS.Dismissal >= p.APS.Timestamp {
			t.Fatal("missing immediate dismissal")
		}
	}
}

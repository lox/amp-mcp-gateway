package gateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type watchTransport func(*http.Request) (*http.Response, error)

func (f watchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOperationWatch(t *testing.T) {
	g, s, b := fixture(t)
	ctx := agentCtx(t, g)
	o, err := g.submit(ctx, input("watch-test-001", "confidential note"))
	if err != nil {
		t.Fatal(err)
	}
	callback := "https://ampcode.com/api/plugin-triggers/webhooks/" + strings.Repeat("x", 43)
	tag := strings.Repeat("a", 64)
	register := func(ctx context.Context, url string, want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, "POST", "/watches/"+o.ID, strings.NewReader(url+"\n"+tag))
		w := httptest.NewRecorder()
		g.orbHandler().ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), tag) || strings.Contains(w.Body.String(), url) {
			t.Fatalf("watch status %d, want %d, response bytes %d", w.Code, want, w.Body.Len())
		}
	}
	other := demoIdentity("owner")
	other.ThreadID = "T-00000000-0000-0000-0000-000000000002"
	register(withAmpIdentity(t.Context(), other), callback, 404)
	register(ctx, strings.Replace(callback, "ampcode.com", "ampcode.com.example", 1), 400)
	register(ctx, callback+"?next=elsewhere", 400)
	register(ctx, callback, 204)
	register(ctx, callback, 204)
	deliveries := make(chan string, 2)
	g.watchTransport = watchTransport(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.String() != callback || r.Method != "POST" || string(body) != tag || r.Header.Get("Idempotency-Key") != tag {
			t.Error("unexpected notification destination, body or key")
		}
		saved, err := s.Get(r.Context(), o.ID)
		if err != nil || saved.Status != "succeeded" {
			t.Error("notification preceded persisted result")
		}
		deliveries <- saved.Status
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	h, cookie := adminUI(t, g, nil)
	runWorker(t, g)
	if w := formRequest(h, cookie, "POST", "/operations/"+o.ID+"/approve", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("approval form: %d", w.Code)
	}
	select {
	case status := <-deliveries:
		t.Log("delivered opaque watch after", status)
	case <-time.After(4 * time.Second):
		t.Fatal("no delivery")
	}
	register(ctx, callback, 409)
	if b.calls.Load() != 1 {
		t.Fatal("expected one dispatch")
	}
}

func TestWatchDeliveryFailures(t *testing.T) {
	g, _, _ := fixture(t)
	body := []byte("https://ampcode.com/api/plugin-triggers/webhooks/" + strings.Repeat("x", 43) + "\n" + strings.Repeat("b", 64))
	for _, tc := range []struct {
		status, attempt int
		retry           bool
	}{
		{307, 0, false}, {404, 0, false}, {429, 0, true}, {503, 0, true}, {503, 5, false},
	} {
		calls := 0
		g.watchTransport = watchTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls > 1 {
				t.Fatal("followed webhook redirect")
			}
			return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": {"https://other.example/"}, "Retry-After": {"45"}}, Body: http.NoBody}, nil
		})
		delay := g.postWatch(t.Context(), body, tc.attempt)
		if calls != 1 || (delay > 0) != tc.retry || tc.retry && delay < 45*time.Second {
			t.Fatalf("status %d attempt %d: %d calls, delay %v", tc.status, tc.attempt, calls, delay)
		}
	}
}

package gateway

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIPhonePairingUI(t *testing.T) {
	g, _, _ := fixture(t)
	h, cookie := adminUI(t, g, nil)
	page := func() string {
		t.Helper()
		w := formRequest(h, cookie, "GET", "/iphone", nil)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("pairing page: status %d, cache-control %q", w.Code, w.Header().Get("Cache-Control"))
		}
		return w.Body.String()
	}
	post := func(action, code string, want int) {
		t.Helper()
		w := formRequest(h, cookie, "POST", "/iphone/"+action, url.Values{"code": {code}})
		if w.Code != want || (want == http.StatusSeeOther && w.Header().Get("Location") != "/iphone") {
			t.Fatalf("%s: status %d, want %d and redirect on success", action, w.Code, want)
		}
	}
	const prefix = "http://localhost/iphone#owner:"
	if strings.Contains(page(), prefix) {
		t.Fatal("GET started a pairing")
	}
	start := time.Now()
	post("pair", "", http.StatusSeeOther)
	p := g.pairing
	if p == nil || p.Token == "" || p.Expires.Before(start.Add(10*time.Minute)) || p.Expires.After(time.Now().Add(10*time.Minute)) {
		t.Fatal("expected a new ten-minute pairing")
	}
	if !strings.Contains(page(), prefix+p.Token) {
		t.Fatal("missing owner pairing link")
	}
	poll := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/iphone?waiting="+strconv.FormatInt(p.Expires.UnixNano(), 10), nil)
		r.AddCookie(cookie)
		r.Header.Set("HX-Request", "true")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := poll(); w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatal("poll replaced the link while the user could be copying it")
	}
	const oldCode, code = "abcde0123456", "123456789abc"
	p.Device = &phoneDevice{Code: oldCode}
	for _, body := range []string{page(), poll().Body.String()} {
		if strings.Contains(body, p.Token) || !strings.Contains(body, oldCode) {
			t.Fatal("expected comparison code instead of consumed link")
		}
	}
	// A second tab starts over while the first still shows the previous code.
	post("pair", "", http.StatusSeeOther)
	if g.pairing.Token == p.Token {
		t.Fatal("starting over reused the pairing token")
	}
	if !strings.Contains(poll().Body.String(), g.pairing.Token) {
		t.Fatal("other tab still shows the replaced link")
	}
	g.pairing.Device = &phoneDevice{Code: code}
	post("confirm", oldCode, http.StatusConflict)
	post("confirm", code, http.StatusSeeOther)
	post("confirm", code, http.StatusConflict)
	post("pair", "", http.StatusConflict)
	post("revoke", oldCode, http.StatusConflict)
	if !strings.Contains(page(), code) {
		t.Fatal("paired device no longer visible")
	}
	post("revoke", code, http.StatusSeeOther)
	if strings.Contains(page(), code) {
		t.Fatal("revoked device still visible")
	}
	post("pair", "", http.StatusSeeOther)
}

func TestIPhoneExpiredConfirmation(t *testing.T) {
	g, _, _ := fixture(t)
	h, cookie := adminUI(t, g, nil)
	const code = "012345abcdef"
	g.pairing = &phonePair{Expires: time.Now().Add(-time.Minute), Device: &phoneDevice{Code: code}}
	w := formRequest(h, cookie, "POST", "/iphone/confirm", url.Values{"code": {code}})
	if w.Code != http.StatusConflict || g.phone != nil {
		t.Fatalf("expired confirmation: status %d, paired %t", w.Code, g.phone != nil)
	}
}

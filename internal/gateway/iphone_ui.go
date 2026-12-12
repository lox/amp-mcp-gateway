package gateway

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (g *Gateway) iphoneRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /iphone", g.iphonePage)
	mux.HandleFunc("POST /iphone/pair", func(w http.ResponseWriter, r *http.Request) {
		g.phoneMu.Lock()
		if g.phone != nil {
			g.phoneMu.Unlock()
			http.Error(w, "Revoke the paired iPhone first.", http.StatusConflict)
			return
		}
		g.pairing = &phonePair{Token: rand.Text(), Expires: time.Now().Add(10 * time.Minute)}
		g.phoneMu.Unlock()
		http.Redirect(w, r, "/iphone", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /iphone/confirm", g.changePhone(false))
	mux.HandleFunc("POST /iphone/revoke", g.changePhone(true))
}

func (g *Gateway) iphonePage(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"Section": "approvals", "IPhonePage": true}
	g.phoneMu.Lock()
	if g.phone != nil {
		data["PairedCode"] = g.phone.Code
	} else if p := g.pairing; p != nil && time.Now().Before(p.Expires) {
		data["Expires"] = p.Expires
		if p.Device != nil {
			data["ComparisonCode"] = p.Device.Code
		} else {
			data["Waiting"] = strconv.FormatInt(p.Expires.UnixNano(), 10)
			data["PairingLink"] = strings.TrimRight(g.cfg.BaseURL, "/") + "/iphone#" + url.QueryEscape(g.cfg.AmpUserID) + ":" + p.Token
		}
	}
	g.phoneMu.Unlock()
	// Leave the input and its selection intact until this link changes.
	if r.Header.Get("HX-Request") == "true" && data["Waiting"] == r.URL.Query().Get("waiting") {
		w.Header().Set("Vary", "HX-Request")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	g.renderLive(w, r, "iphone", data, false)
}

func (g *Gateway) changePhone(revoke bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if parseForm(w, r, 4096) != nil || len(r.PostForm["code"]) != 1 {
			http.Error(w, "Invalid device code.", http.StatusBadRequest)
			return
		}
		code := r.PostForm.Get("code")
		actor := browserActor(r)
		// Check the code shown in this tab and persist the decision atomically.
		g.phoneMu.Lock()
		var shown, next *phoneDevice
		if revoke {
			shown = g.phone
		} else if p := g.pairing; g.phone == nil && p != nil && time.Now().Before(p.Expires) {
			shown, next = p.Device, p.Device
		}
		if shown == nil || code == "" || code != shown.Code {
			g.phoneMu.Unlock()
			http.Error(w, "Pairing changed or expired. Refresh the iPhone page.", http.StatusConflict)
			return
		}
		err := g.savePhone(r.Context(), next, actor)
		if err == nil {
			g.pairing = nil
		}
		g.phoneMu.Unlock()
		if err != nil {
			http.Error(w, "Could not save iPhone pairing.", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, "/iphone", http.StatusSeeOther)
	}
}

const iphoneHTML = `{{define "iphone"}}<div class="setup" {{if .Waiting}}hx-get="/iphone?waiting={{.Waiting}}" hx-trigger="every 3s" hx-swap="outerHTML"{{end}}><a href="/approvals">← Approvals</a><div class="heading"><div><h1>iPhone approvals</h1><p class="sub">Review and approve tool calls from one paired iPhone.</p></div></div>
<section class="card">
{{if .PairedCode}}
<h2>Device <span class="badge succeeded">Paired</span></h2>
<dl><dt>Device code</dt><dd><code class="relay-code">{{.PairedCode}}</code></dd></dl>
<p>If your iPhone still shows the code, tap <strong>Check pairing</strong> in the app.</p>
<p class="help">Revoke this iPhone to stop its access or pair a different phone.</p>
<div class="actions"><form method="post" action="/iphone/revoke"><input type="hidden" name="code" value="{{.PairedCode}}"><button class="danger">Revoke iPhone</button></form></div>
{{else if .ComparisonCode}}
<h2>Compare codes</h2><p>Confirm only if your iPhone shows this gateway’s address and all 12 characters below. If either differs, start over.</p>
<p><code class="relay-code relay-code-large">{{.ComparisonCode}}</code></p><p class="help">Confirm before {{.Expires.UTC.Format "15:04:05 UTC"}}.</p>
<div class="actions"><form method="post" action="/iphone/confirm"><input type="hidden" name="code" value="{{.ComparisonCode}}"><button class="primary">Confirm pairing</button></form><form method="post" action="/iphone/pair"><button>Start over</button></form></div>
{{else if .PairingLink}}
<h2>Waiting for your iPhone</h2><p>Paste this link into the iPhone app and tap Continue. A comparison code will appear here. If it doesn’t, refresh this page.</p>
<input class="relay-address" readonly value="{{.PairingLink}}" aria-label="Pairing link">
<p class="help">Keep this single-use link private. Pairing expires at {{.Expires.UTC.Format "15:04:05 UTC"}}.</p>
<div class="actions"><a class="button primary" href="/iphone">Refresh</a><form method="post" action="/iphone/pair"><button>Start over</button></form></div>
{{else}}
<h2>Pair an iPhone</h2><p class="help">Create a single-use link to paste into the iPhone app. You’ll have 10 minutes to compare codes and confirm here.</p>
<div class="actions"><form method="post" action="/iphone/pair"><button class="primary">Create pairing link</button></form></div>
{{end}}</section></div>{{end}}`

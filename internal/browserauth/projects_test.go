package browserauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

func TestAmpNameLookups(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("lookup did not send the delegated token")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/projects/personal":
			_, _ = w.Write([]byte(`{"id":"personal","namespace":"lox","name":"selfhosted-ovh","owner":{"type":"user","id":"user-1"}}`))
		case "/api/v2/projects/team":
			_, _ = w.Write([]byte(`{"id":"team","namespace":"team","name":"gateway","owner":{"type":"workspace","id":"ws","name":"Team"}}`))
		case "/api/v2/projects/swapped":
			_, _ = w.Write([]byte(`{"id":"other","namespace":"x","name":"y","owner":{"type":"user","id":"u"}}`))
		case "/api/v2/threads/T-1/metadata":
			_, _ = w.Write([]byte(`{"id":"T-1","title":"Fix login"}`))
		case "/api/v2/threads/T-broken/metadata":
			http.Error(w, "sensitive provider error", http.StatusForbidden)
		case "/api/v2/threads/T-1/messages":
			var body map[string]any
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body["message"] != "notice" {
				t.Errorf("message request %s %v", r.Method, body)
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"thread":{"id":"T-1","url":"https://ampcode.com/threads/T-1"},"messageID":"m"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	a := &Auth{actorURL: server.URL + "/api/v2/actor", client: server.Client()}
	token := &oauth2.Token{AccessToken: "fixture"}
	if p, err := a.LookupProject(t.Context(), token, "personal"); err != nil || p != (ProjectLabel{Name: "lox/selfhosted-ovh"}) {
		t.Fatalf("personal project = %#v, %v", p, err)
	}
	if p, err := a.LookupProject(t.Context(), token, "team"); err != nil || p != (ProjectLabel{Name: "team/gateway", WorkspaceID: "ws", WorkspaceName: "Team"}) {
		t.Fatalf("workspace project = %#v, %v", p, err)
	}
	if _, err := a.LookupProject(t.Context(), token, "swapped"); err == nil {
		t.Fatal("accepted a response for a different project ID")
	}
	if _, err := a.LookupProject(t.Context(), token, "missing"); !IsNotFound(err) {
		t.Fatalf("missing project err = %v", err)
	}
	if title, err := a.LookupThreadTitle(t.Context(), token, "T-1"); err != nil || title != "Fix login" {
		t.Fatalf("thread title = %q, %v", title, err)
	}
	if _, err := a.LookupThreadTitle(t.Context(), token, "T-outside"); !IsNotFound(err) {
		t.Fatalf("outside thread err = %v", err)
	}
	if _, err := a.LookupThreadTitle(t.Context(), token, "T-broken"); err == nil || IsNotFound(err) {
		t.Fatalf("forbidden thread err = %v", err)
	}
	if err := a.PostThreadMessage(t.Context(), token, "T-1", "notice"); err != nil {
		t.Fatalf("post message: %v", err)
	}
	// Amp answers 404 for threads that are not the owner's orb threads.
	if err := a.PostThreadMessage(t.Context(), token, "T-outside", "notice"); err == nil || strings.Contains(err.Error(), "page not found") {
		t.Fatalf("outside thread post err = %v", err)
	}
}

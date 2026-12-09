package store

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestCatalogueEncryptionRestartAndRevocation(t *testing.T) {
	s, path, key := testStore(t)
	ctx := t.Context()
	raw := []byte(`{"Connections":[{"BearerToken":"private-catalogue-credential"}]}`)
	if err := s.SaveCatalogue(ctx, raw); err != nil {
		t.Fatal(err)
	}
	var ciphertext []byte
	if err := s.db.QueryRow("SELECT payload FROM catalogue").Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte("private-catalogue-credential")) {
		t.Fatal("catalogue stored in plaintext")
	}
	s.Close()
	wrong, err := Open(path, base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32))))
	if err == nil {
		wrong.Close()
		t.Fatal("wrong key accepted on catalogue-only database")
	}
	s, err = Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := s.LoadCatalogue(ctx)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("catalogue lost across restart")
	}
	for _, status := range []string{"ready", "pending"} {
		if _, err := s.Submit(ctx, operation(status, status)); err != nil {
			t.Fatal(err)
		}
	}
	running, err := s.Claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCatalogue(ctx, []byte("changed")); err == nil {
		t.Fatal("catalogue changed during dispatch")
	}
	got, _ = s.LoadCatalogue(ctx)
	if !bytes.Equal(got, raw) {
		t.Fatal("failed update was not atomic")
	}
	if err := s.Finish(ctx, running, "succeeded", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Submit(ctx, operation("second-ready", "ready")); err != nil {
		t.Fatal(err)
	}
	lease := CredentialLease{ID: "catalogue-bound-lease", OperationID: "pending", Integration: "fly", CredentialDigest: "credential-v1", Expires: time.Now().Add(time.Minute).Unix()}
	if err := s.CreateCredentialLease(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCatalogue(ctx, []byte("changed")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemCredentialLeaseForIntegrations(ctx, lease.ID, lease, map[string]string{"fly": "credential-v1"}); err == nil {
		t.Fatal("credential lease survived catalogue update")
	}
	for _, id := range []string{"pending", "second-ready"} {
		o, err := s.Get(ctx, id)
		if err != nil || o.Status != "denied" {
			t.Fatal("queued authority survived update")
		}
	}
	events, err := s.Events(ctx)
	if err != nil {
		t.Fatal(err)
	}
	revoked := 0
	for _, e := range events {
		if e.Actor == "catalogue-changed" && e.Kind == "denied" {
			revoked++
		}
	}
	if revoked != 2 {
		t.Fatal("missing revocation audit")
	}
}

func TestDedicatedSecretsAreEncryptedAtomicAndLegacySafe(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	secret := []byte("private-secret-value")
	if err := s.SaveCatalogueProtectingWithSecrets(ctx, []byte("catalogue-v1"), nil, map[string][]byte{"deploy_key": secret}); err != nil {
		t.Fatal(err)
	}
	var ciphertext []byte
	if err := s.db.QueryRow("SELECT payload FROM secrets WHERE id='deploy_key'").Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte("private-secret-value")) {
		t.Fatal("secret stored in plaintext")
	}
	if err := s.SaveCatalogue(ctx, []byte("catalogue-v2")); err != nil {
		t.Fatal(err)
	}
	assertSecret := func() {
		t.Helper()
		got, err := s.LoadSecrets(ctx)
		if err != nil || !bytes.Equal(got["deploy_key"], secret) {
			t.Fatalf("secret changed: %q, %v", got["deploy_key"], err)
		}
	}
	assertSecret()
	if _, err := s.Submit(ctx, operation("running-secret-save", "ready")); err != nil {
		t.Fatal(err)
	}
	running, err := s.Claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCatalogueProtectingWithSecrets(ctx, []byte("catalogue-v3"), nil, map[string][]byte{"deploy_key": []byte("replacement")}); err == nil {
		t.Fatal("secret changed during dispatch")
	}
	assertSecret()
	if err := s.Finish(ctx, running, "failed", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCatalogueProtectingWithSecrets(ctx, []byte("catalogue-v3"), nil, map[string][]byte{}); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadSecrets(ctx)
	if err != nil || len(got) != 0 {
		t.Fatalf("removed secret retained: %#v, %v", got, err)
	}
}

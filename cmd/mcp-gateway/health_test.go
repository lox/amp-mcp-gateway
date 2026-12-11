package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHealthDegradesOnLowMemory(t *testing.T) {
	for _, tc := range []struct {
		name, meminfo string
		code          int
		body          string
	}{
		// Free memory is low but cache is reclaimable: 400 MB of 1 GB in use.
		{"reclaimable cache", "MemTotal: 1000000 kB\nMemFree: 50000 kB\nMemAvailable: 600000 kB\n", 200, `"memory_used_percent":40`},
		{"short", "MemTotal: 1000000 kB\nMemFree: 50000 kB\nMemAvailable: 140000 kB\n", 503, `"memory 86% used"`},
		{"unreadable", "", 200, `"status":"ok"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "meminfo")
			if tc.meminfo != "" {
				if err := os.WriteFile(path, []byte(tc.meminfo), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			w := httptest.NewRecorder()
			health(t.Context(), func() []*accountRuntime { return nil }, path).ServeHTTP(w, httptest.NewRequest("GET", "/health", nil))
			if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.body) {
				t.Fatalf("got %d %s", w.Code, w.Body)
			}
		})
	}
}

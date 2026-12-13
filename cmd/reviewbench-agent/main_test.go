package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewContinuation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		calls int
		ok    bool
	}{
		{"valid", 1, true},
		{"repair", 2, true},
		{"invalid twice", 2, false},
		{"wrong continuation", 2, false},
		{"truncated", 1, false},
		{"malformed stream", 1, false},
		{"wrong result", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("SCENARIO", tc.name)
			t.Setenv("CALLS", filepath.Join(dir, "calls"))
			t.Setenv("AMP_API_KEY", "fixture")
			t.Setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
			script := `#!/bin/sh
set -eu
id=T-00000000-0000-0000-0000-000000000123
other=T-00000000-0000-0000-0000-000000000456
case "$*" in
  'threads export '*) echo '{"meta":{"threadAgent":{"pluginAgentModeKey":"reviewbot-v1"}}}'; exit;;
  'threads archive '*)
    while [ "$1" != --settings-file ]; do shift; done
    grep -Fq '"amp.proxy":"http://proxy.invalid:8080"' "$2"
    touch "$CALLS.archived"; exit;;
esac
echo "$*" >> "$CALLS"
prompt=$(cat)
answer='{"summary":"ok","findings":[]}'
case "$*" in
  "threads continue $id "*)
    case "$prompt" in *'Do not review again.'*) ;; *) exit 1;; esac
    if [ "$SCENARIO" = 'wrong continuation' ]; then id=$other; fi
    if [ "$SCENARIO" = 'invalid twice' ]; then answer=bad; fi;;
  *) case "$SCENARIO" in repair|'invalid twice'|'wrong continuation') answer=bad;; esac;;
esac
printf '{"type":"system","subtype":"init","session_id":"%s"}\n' "$id"
if [ "$SCENARIO" = truncated ]; then exit 0; fi
if [ "$SCENARIO" = 'malformed stream' ]; then echo broken; fi
if [ "$SCENARIO" = 'wrong result' ]; then id=$other; fi
printf '{"type":"result","session_id":"%s","result":"%s"}\n' "$id" "$(printf %s "$answer" | sed 's/"/\\"/g')"
echo '{"type":"result","is_error":true,"error":"User cancelled"}'
`
			if err := os.WriteFile(filepath.Join(dir, "amp"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RB_REPO", dir)
			t.Setenv("RB_NWO", "org/repo")
			t.Setenv("RB_PR_NUMBER", "1")
			t.Setenv("RB_BASE", "base")
			t.Setenv("RB_HEAD", "head")
			t.Setenv("RB_OUT", filepath.Join(dir, "out"))
			t.Setenv("RB_DIFF", filepath.Join(dir, "diff"))
			if err := os.WriteFile(os.Getenv("RB_DIFF"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			err := run()
			if _, err := os.Stat(os.Getenv("CALLS") + ".archived"); err != nil {
				t.Fatal("thread was not archived using the benchmark proxy")
			}
			calls, _ := os.ReadFile(os.Getenv("CALLS"))
			_, stat := os.Stat(os.Getenv("RB_OUT"))
			if (err == nil) != tc.ok || (stat == nil) != tc.ok || strings.Count(string(calls), "\n") != tc.calls {
				t.Fatalf("run: %v, output: %v, calls: %s", err, stat, calls)
			}
		})
	}
}

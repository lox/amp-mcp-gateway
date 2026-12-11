package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// memoryLimit is the share of host memory in use past which the gateway
// counts as degraded; two reviews per account share one small machine.
const memoryLimit = 85

// healthCache bounds the work anonymous requests can cause: each fresh answer
// decrypts reviews from every account.
const healthCache = 30 * time.Second

// health answers 503 while reviews stop moving or host memory runs short, so
// an uptime monitor alerts. /healthz stays a liveness check: Fly routes on it.
func health(accounts func() []*accountRuntime, meminfo string) http.Handler {
	var mu sync.Mutex
	var checked time.Time
	var code int
	var answer []byte
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(checked) >= healthCache {
			// A client hanging up must not cache a failed read for everyone.
			code, answer = checkHealth(context.WithoutCancel(r.Context()), accounts(), meminfo)
			checked = time.Now()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write(answer)
	})
}

func checkHealth(ctx context.Context, accounts []*accountRuntime, meminfo string) (int, []byte) {
	body := struct {
		Status        string   `json:"status"`
		Problems      []string `json:"problems"`
		MemoryPercent *int     `json:"memory_used_percent,omitempty"`
	}{Status: "ok", Problems: []string{}}
	now := time.Now()
	for _, account := range accounts {
		if account.gateway.Reviews == nil {
			continue
		}
		problems, err := account.gateway.Reviews.Health(ctx, now)
		if err != nil {
			slog.Error("review health", "error", err)
			problems = []string{"could not read an account's reviews"}
		}
		body.Problems = append(body.Problems, problems...)
	}
	if used, ok := memoryUsed(meminfo); ok {
		body.MemoryPercent = &used
		if used >= memoryLimit {
			body.Problems = append(body.Problems, fmt.Sprintf("memory %d%% used", used))
		}
	}
	code := http.StatusOK
	if len(body.Problems) > 0 {
		body.Status, code = "degraded", http.StatusServiceUnavailable
	}
	answer, _ := json.Marshal(body)
	return code, answer
}

// memoryUsed reads the percentage of memory the kernel cannot reclaim.
func memoryUsed(path string) (int, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	kb := map[string]float64{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		name, rest, _ := strings.Cut(scanner.Text(), ":")
		if n, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 64); err == nil {
			kb[name] = n
		}
	}
	total, available := kb["MemTotal"], kb["MemAvailable"]
	if total == 0 {
		return 0, false
	}
	return int(100 * (total - available) / total), true
}

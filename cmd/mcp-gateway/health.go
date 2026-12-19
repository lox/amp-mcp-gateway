package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// memoryLimit is the share of host memory in use past which the gateway
// counts as degraded.
const memoryLimit = 85

func health(meminfo string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := struct {
			Status        string   `json:"status"`
			Problems      []string `json:"problems"`
			MemoryPercent *int     `json:"memory_used_percent,omitempty"`
		}{Status: "ok", Problems: []string{}}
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
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	})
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

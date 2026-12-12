package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
)

// Only Amp plugin callbacks, never arbitrary destinations or redirect targets.
var watchBody = regexp.MustCompile(`^https://ampcode\.com/api/plugin-triggers/webhooks/[A-Za-z0-9_-]{43}\n[a-f0-9]{64}$`)

func (g *Gateway) watchOperation(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	caller, err := g.agent(ctx)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	o, err := g.getOperation(ctx, r.PathValue("id"))
	if err != nil || o.AmpThreadID != caller.ThreadID || o.AmpSubject != caller.Subject ||
		o.AmpUserID != caller.UserID || o.AmpProjectID != caller.ProjectID || o.AmpWorkspaceID != caller.WorkspaceID {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256))
	if err != nil || !watchBody.Match(body) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	err = g.store.WatchOperation(ctx, o, body)
	switch {
	case errors.Is(err, store.ErrNotPending):
		w.WriteHeader(http.StatusConflict)
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (g *Gateway) signalWatches() {
	select {
	case g.watchReady <- struct{}{}:
	default:
	}
}

// Delivery never blocks the dispatch worker. The ledger is authoritative even
// if a signal is lost or the gateway restarts between completion and delivery.
func (g *Gateway) deliverWatches(ctx context.Context) {
	timer := time.NewTicker(10 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-g.watchReady:
		case <-timer.C:
		}
		for ctx.Err() == nil {
			id, body, attempts, err := g.store.DueWatch(ctx)
			if err != nil {
				if ctx.Err() == nil {
					slog.Warn("cannot read operation watches")
				}
				break
			}
			if id == "" {
				break
			}
			retry := g.postWatch(ctx, body, attempts)
			if err := g.store.FinishWatch(ctx, id, retry); err != nil {
				break
			}
		}
	}
}

func (g *Gateway) postWatch(ctx context.Context, body []byte, attempts int) time.Duration {
	url, tag, _ := strings.Cut(string(body), "\n")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(tag))
	if err != nil {
		return 0
	}
	req.Header.Set("Idempotency-Key", tag)
	req.Header.Set("Content-Type", "text/plain")
	client := http.Client{Transport: g.watchTransport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return 0
		}
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			slog.Warn("operation webhook rejected", "status", resp.StatusCode)
			return 0
		}
	}
	// Never log transport errors: they include the capability URL.
	if attempts >= 5 {
		slog.Warn("operation webhook delivery exhausted")
		return 0
	}
	delay := 10 * time.Second << attempts
	if err == nil {
		if seconds, err := strconv.ParseUint(resp.Header.Get("Retry-After"), 10, 32); err == nil {
			delay = max(delay, time.Duration(seconds)*time.Second)
		}
	}
	return delay
}

package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"
)

// threadNoticeCursor stores the last audit sequence considered for notices.
const threadNoticeCursor = "thread-notices/v1"

const threadNoticeInterval = 10 * time.Second

// RunThreadNotices tells the Amp thread that submitted an operation needing
// approval when that operation finishes, is denied or expires, so its agent
// can end its turn instead of polling. It returns at once without NotifyThread.
func (g *Gateway) RunThreadNotices(ctx context.Context) error {
	if g.NotifyThread == nil {
		return nil
	}
	ticker := time.NewTicker(threadNoticeInterval)
	defer ticker.Stop()
	for {
		if err := g.sendThreadNotices(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("thread notices unavailable", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (g *Gateway) sendThreadNotices(ctx context.Context) error {
	raw, err := g.store.LoadToken(ctx, threadNoticeCursor)
	if err != nil {
		return err
	}
	if raw == nil {
		// Start at the present: never announce outcomes from before this feature.
		latest, err := g.store.EventSequence(ctx)
		if err != nil {
			return err
		}
		return g.store.SaveToken(ctx, threadNoticeCursor, []byte(strconv.FormatInt(latest, 10)))
	}
	cursor, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return err
	}
	events, err := g.store.ApprovalOutcomes(ctx, cursor, 50)
	if err != nil {
		return err
	}
	for _, e := range events {
		// Advance before posting: a notice is a write to Amp, so an ambiguous
		// attempt is never repeated. The agent falls back to get_operation.
		if err := g.store.SaveToken(ctx, threadNoticeCursor, []byte(strconv.FormatInt(e.Sequence, 10))); err != nil {
			return err
		}
		o, err := g.store.Get(ctx, e.Operation)
		// Only the verified thread that submitted the operation, for this owner.
		if err != nil || o.AmpUserID != g.cfg.AmpUserID || !ampThreadID.MatchString(o.AmpThreadID) {
			continue
		}
		// Fixed text with gateway-validated values only: never tool names,
		// arguments or upstream results, which are untrusted.
		message := fmt.Sprintf("MCP gateway notice: operation `%s` is now `%s`. Call the gateway's get_operation with this ID to read the outcome, then continue the task that submitted it. This automated notice is not a new request.", o.ID, e.Kind)
		if err := g.NotifyThread(ctx, o.AmpThreadID, message); err != nil {
			slog.Warn("thread notice not delivered", "operation", o.ID, "error", err)
		}
	}
	return nil
}

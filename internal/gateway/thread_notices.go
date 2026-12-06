package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
)

// ThreadNotifier posts messages to the account owner's Amp threads.
type ThreadNotifier interface {
	// Reaches reports whether notices can reach threads in this workspace
	// with the owner's current grant and stored token.
	Reaches(ctx context.Context, workspace string) (bool, error)
	Notify(ctx context.Context, thread, message string) error
}

// threadNoticeCursor stores the last audit sequence considered for notices.
const threadNoticeCursor = "thread-notices/v1"

const threadNoticeInterval = 10 * time.Second

// threadNotice reports whether a notice will be attempted for pending o in
// the calling thread, which must be the thread that submitted o.
func (g *Gateway) threadNotice(ctx context.Context, o store.Operation) bool {
	caller, _ := ctx.Value(ampIdentityKey{}).(ampIdentity)
	if o.Status != "pending" || caller.ThreadID != o.AmpThreadID {
		return false
	}
	ok, err := g.noticeTarget(ctx, o)
	return ok && err == nil
}

// noticeTarget accepts only the verified thread that submitted o, for this
// account's owner, in a workspace the owner's grant reaches.
func (g *Gateway) noticeTarget(ctx context.Context, o store.Operation) (bool, error) {
	if g.Notifier == nil || o.AmpUserID != g.cfg.AmpUserID || !ampThreadID.MatchString(o.AmpThreadID) {
		return false, nil
	}
	return g.Notifier.Reaches(ctx, o.AmpWorkspaceID)
}

// RunThreadNotices tells the Amp thread that submitted an operation needing
// approval when that operation finishes, is denied or expires, so its agent
// can end its turn instead of polling. It returns at once without a Notifier.
func (g *Gateway) RunThreadNotices(ctx context.Context) error {
	if g.Notifier == nil {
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
		// A failed read is safe to retry, so it does not advance the cursor.
		o, err := g.store.Get(ctx, e.Operation)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		send := false
		if err == nil {
			if send, err = g.noticeTarget(ctx, o); err != nil {
				return err
			}
		}
		// Advance before posting: a notice is a write to Amp, so an ambiguous
		// attempt is never repeated. The agent falls back to get_operation.
		if err := g.store.SaveToken(ctx, threadNoticeCursor, []byte(strconv.FormatInt(e.Sequence, 10))); err != nil {
			return err
		}
		if !send {
			continue
		}
		// Fixed text with gateway-validated values only: never tool names,
		// arguments or upstream results, which are untrusted.
		message := fmt.Sprintf("MCP gateway notice: operation `%s` is now `%s`. Call the gateway's get_operation with this ID to read the outcome, then continue the task that submitted it. This automated notice is not a new request.", o.ID, e.Kind)
		if err := g.Notifier.Notify(ctx, o.AmpThreadID, message); err != nil {
			slog.Warn("thread notice not delivered", "operation", o.ID, "error", err)
		}
	}
	return nil
}

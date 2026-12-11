package reviews

import (
	"context"
	"fmt"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
)

// Thresholds past which this account's queue counts as stuck. A GitHub check
// left in progress always shows here too: its review is still queued, still
// running, or unknown until recovery closes the check.
const (
	pausedAfter   = 20 * time.Minute // a queued review waiting behind an unknown outcome
	waitingAfter  = 45 * time.Minute // the oldest queued review
	overdueAfter  = 15 * time.Minute // a running review past its own timeout
	failureWindow = time.Hour
	failureLimit  = 3
)

// Health describes what keeps this account's reviews from moving, or nothing
// when they move. The words are public: counts and ages, never repositories.
func (s *Service) Health(ctx context.Context, now time.Time) ([]string, error) {
	var problems []string
	oldest, err := s.decodeAll(s.store.QueuedReviews(ctx, 1))
	if err != nil {
		return nil, err
	}
	blocker, err := s.Blocker(ctx)
	if err != nil {
		return nil, err
	}
	if len(oldest) > 0 {
		wait := oldest[0].Timing(now).Queued
		if blocker != nil && wait > pausedAfter {
			problems = append(problems, fmt.Sprintf("queue paused: a review has waited %s behind a review with an unknown outcome", minutes(wait)))
		} else if wait > waitingAfter {
			problems = append(problems, fmt.Sprintf("queue not moving: the oldest queued review has waited %s", minutes(wait)))
		}
	}
	running, err := s.list(ctx, store.ReviewRunning, 100)
	if err != nil {
		return nil, err
	}
	for _, j := range running {
		if over := now.Sub(time.Unix(0, j.Attempted)) - jobTimeout(j); over > overdueAfter {
			problems = append(problems, fmt.Sprintf("review stuck running: %s past its %s timeout", minutes(over), minutes(jobTimeout(j))))
		}
	}
	failed, err := s.list(ctx, store.ReviewFailed, 50)
	if err != nil {
		return nil, err
	}
	recent := 0
	for _, j := range failed {
		if now.Sub(time.Unix(j.Completed, 0)) <= failureWindow {
			recent++
		}
	}
	if recent >= failureLimit {
		problems = append(problems, fmt.Sprintf("reviews failing: %d failed in the last hour", recent))
	}
	return problems, nil
}

func minutes(d time.Duration) string { return fmt.Sprintf("%dm", int(d.Minutes())) }

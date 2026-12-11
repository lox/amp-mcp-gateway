package reviews

import (
	"cmp"
	"context"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
)

// DailyUsage attributes all attempts to the review's UTC creation day.
// Known counts distinguish recorded zero costs from missing usage.
type DailyUsage struct {
	Date                               time.Time
	Reviews, Threads, Known, Estimates int
	Credits, ProviderEstimate          float64
	// Outcomes: Issues are succeeded reviews with blocking or advisory
	// findings; Open is queued, running or unknown.
	Passed, Issues, Failed, Cancelled, Open int
	// Timed reviews have a queue/run split; Queued and Running sum it and
	// MaxQueued is the longest wait, to now for unfinished reviews.
	Timed                      int
	Queued, Running, MaxQueued time.Duration
	// Pauses started this day by reviews created in the window, and their
	// length to now while ongoing. Concurrent pauses each count.
	Pauses int
	Paused time.Duration
}

// UsageSummary returns today's partial UTC day and the preceding 29 days,
// including records beyond the history list's page limit.
func (s *Service) UsageSummary(ctx context.Context, now time.Time) ([]DailyUsage, error) {
	start := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -29)
	days := make([]DailyUsage, 30)
	for i := range days {
		days[i].Date = start.AddDate(0, 0, i)
	}
	err := s.store.VisitReviews(ctx, start.UnixNano(), now.UnixNano(), func(r store.ReviewRecord) error {
		j, err := s.decode(r)
		if err != nil {
			return err
		}
		d := &days[time.Unix(0, r.Created).Sub(start)/(24*time.Hour)]
		d.Reviews++
		d.Threads += len(j.Threads)
		c := j.Cost()
		d.Known += c.Known
		d.Credits += c.Credits
		d.Estimates += c.Estimates
		d.ProviderEstimate += c.ProviderEstimate
		switch {
		case j.Status == store.ReviewSucceeded && j.Conclusion == "success":
			d.Passed++
		case j.Status == store.ReviewSucceeded:
			d.Issues++
		case j.Status == store.ReviewFailed:
			d.Failed++
		case j.Status == store.ReviewCancelled:
			d.Cancelled++
		default:
			d.Open++
		}
		if t := j.Timing(now); t.Split {
			d.Timed++
			d.Queued += t.Queued
			d.Running += t.Running
			d.MaxQueued = max(d.MaxQueued, t.Queued)
		}
		for _, p := range j.Pauses {
			day := time.Unix(0, p.Start).Sub(start) / (24 * time.Hour)
			if p.Start < start.UnixNano() || day >= 30 {
				continue
			}
			end := time.Unix(0, cmp.Or(p.End, now.UnixNano()))
			days[day].Pauses++
			days[day].Paused += max(0, end.Sub(time.Unix(0, p.Start)))
		}
		return nil
	})
	return days, err
}

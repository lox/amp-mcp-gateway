package reviews

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
	"golang.org/x/sync/errgroup"
)

// Run keeps execution and housekeeping independent, stopping both on shutdown.
func (s *Service) Run(ctx context.Context) error {
	group, ctx := errgroup.WithContext(ctx)
	ignorable := func(err error) bool { return err == nil || errors.Is(err, store.ErrReviewConflict) || ctx.Err() != nil }
	group.Go(func() error {
		for ctx.Err() == nil {
			run, err := s.claim(ctx)
			if !ignorable(err) {
				return err
			}
			if run != nil {
				group.Go(func() error {
					if err := run(); !ignorable(err) {
						return err
					}
					return nil
				})
				continue
			}
			if sleep(ctx, time.Second) != nil {
				break
			}
		}
		return nil
	})
	group.Go(func() error {
		lastReconcile := time.Time{}
		for ctx.Err() == nil {
			if err := s.Maintain(ctx); err != nil && !errors.Is(err, store.ErrReviewConflict) && ctx.Err() == nil {
				return err
			}
			if time.Since(lastReconcile) >= 5*time.Minute {
				s.Reconcile(ctx)
				lastReconcile = time.Now()
			}
			if sleep(ctx, time.Minute) != nil {
				break
			}
		}
		return nil
	})
	return group.Wait()
}

// Step runs one complete review synchronously: the integration-test entry point.
func (s *Service) Step(ctx context.Context) error {
	run, err := s.claim(ctx)
	if run == nil {
		return err
	}
	return run()
}

// claim marks the oldest queued review running, unless the account already
// runs accountReviews or that review's pull request already has one, and
// returns the run that executes it in a shared host slot. A nil run means
// nothing can start now.
func (s *Service) claim(ctx context.Context) (run func() error, err error) {
	s.mu.Lock()
	full := len(s.active) >= accountReviews
	s.mu.Unlock()
	if full {
		return nil, nil
	}
	jobs, err := s.list(ctx, "queued", 100)
	if err != nil || len(jobs) == 0 {
		return nil, err
	}
	if err := s.slots.Acquire(ctx, 1); err != nil {
		return nil, err
	}
	defer func() {
		if run == nil {
			s.slots.Release(1)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.active) >= accountReviews {
		return nil, nil
	}
	// An unknown launch may still be spending credits remotely. Do not let a
	// disconnected account accumulate orbs by moving on to other PRs.
	unknown, err := s.list(ctx, "unknown", 1)
	if err != nil || len(unknown) != 0 {
		return nil, err
	}
	// A newer head of a PR under review waits: the running review notices it
	// is superseded and stops, and the PR never runs two reviews at once.
	busy := map[string]bool{}
	for _, r := range s.active {
		busy[r.pull] = true
	}
	i := len(jobs) - 1
	for i >= 0 && busy[jobs[i].pullKey()] {
		i--
	}
	if i < 0 {
		return nil, nil
	}
	j, err := s.get(ctx, jobs[i].ID)
	if err != nil || j.Status != "queued" {
		return nil, err
	}
	a, ok := s.authorized(j)
	if !ok {
		j.Status, j.Error, j.Completed = "cancelled", "Review configuration changed or authorization revoked", time.Now().Unix()
		return nil, s.update(ctx, &j)
	}
	timeoutCtx, cancelTimeout := context.WithTimeout(ctx, time.Duration(j.TimeoutMinutes)*time.Minute)
	jobCtx, cancelCause := context.WithCancelCause(timeoutCtx)
	cancel := func() { cancelCause(errStopped); cancelTimeout() }
	j.Status, j.Phase = "running", "preflight"
	j.Attempts++
	if j.Started == 0 {
		j.Started = time.Now().UnixNano()
	}
	if err := s.update(ctx, &j); err != nil {
		cancel()
		return nil, err
	}
	s.active[j.ID] = activeReview{pull: j.pullKey(), cancel: cancel}
	return func() error {
		defer s.slots.Release(1)
		defer func() { cancel(); s.mu.Lock(); delete(s.active, j.ID); s.mu.Unlock() }()
		if err := s.review(jobCtx, a, &j); err != nil {
			return err
		}
		// Archive a published review straight away: its orb otherwise keeps
		// billing until the next maintenance pass. That includes a failed second
		// reviewer, which archiving stops. Other outcomes, whose remote thread
		// may still be working, and shutdown stay with maintenance.
		if j.Status != "succeeded" || ctx.Err() != nil {
			return nil
		}
		return s.clean(ctx, j)
	}, nil
}

func (s *Service) checkpoint(ctx context.Context, j *Job, phase string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.authorized(*j); !ok {
		return errUnauthorized
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	j.Phase = phase
	return s.update(ctx, j)
}

func (s *Service) review(ctx context.Context, a App, j *Job) (persistErr error) {
	j.Escalation = nil
	status, message := "failed", "Review could not complete. Inspect its gateway history before rerunning."
	var gh *githubSession
	defer func() {
		finishCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		if j.Status == "succeeded" {
			return
		}
		if ctx.Err() != nil && status != "unknown" {
			status, message = "cancelled", "Review cancelled, superseded, timed out or configuration changed."
			// Unless explicitly stopped, keep a saved first review recoverable:
			// restart recovery publishes it once every thread has stopped.
			if j.Phase == "escalating" && j.Result != nil && !errors.Is(context.Cause(ctx), errStopped) {
				status, message = "unknown", "Interrupted during the second review; recovery publishes the first review once its threads stop."
			}
		}
		// If publishing might have succeeded, do not overwrite it or replay
		// annotations. Leave a visible unknown outcome for recovery/operator.
		if status != "unknown" && j.CheckID != 0 && gh != nil {
			conclusion := "failure"
			if status == "cancelled" {
				conclusion = "cancelled"
			}
			j.Phase = "finishing"
			if persistErr = s.update(finishCtx, j); persistErr != nil {
				return
			}
			// A result can exist even when its publication checkpoint failed.
			// Retain it in history, but only send the failure/cancellation message.
			closing := *j
			closing.Result = nil
			if err := gh.finish(finishCtx, closing, conclusion, message); err != nil {
				message = err.Error()
				if !errors.Is(err, errGitHubRejected) {
					status = "unknown"
				}
			}
		}
		j.Status, j.Error, j.Completed = status, message, time.Now().Unix()
		// A failed write leaves the last durable checkpoint for restart recovery.
		// The claim lock orders an unknown outcome before or after a claim's
		// unknown-outcome check, so no review starts after it is durable. The
		// write gets its own budget: closing the check may have used finishCtx's.
		s.mu.Lock()
		saveCtx, cancelSave := context.WithTimeout(context.Background(), 45*time.Second)
		persistErr = s.update(saveCtx, j)
		cancelSave()
		s.mu.Unlock()
	}()
	var err error
	gh, err = s.github.session(ctx, a, j.Repository)
	if err != nil {
		message = err.Error()
		return
	}
	current, err := gh.current(ctx, *j)
	if err != nil {
		message = err.Error()
		return
	}
	if !current {
		status, message = "cancelled", "PR is closed, draft, transferred or superseded."
		return
	}
	if j.CheckID == 0 {
		if err := s.checkpoint(ctx, j, "creating_check"); err != nil {
			return
		}
		j.CheckID, err = gh.createCheck(ctx, *j)
		if err != nil {
			status, message = "unknown", "GitHub check creation outcome unknown; no automatic retry."
			if errors.Is(err, errGitHubRejected) {
				status, message = "failed", err.Error()
			}
			return
		}
	}
	// The frozen comparison bounds annotations and sizes the diff. Fetch it
	// before the launch checkpoint, so a crash here still requeues the job.
	changed, err := gh.changed(ctx, *j)
	if err != nil {
		message = err.Error()
		return
	}
	// A launch into a missing project exits before naming a thread, which is
	// indistinguishable from a lost one and would pause the account. Nothing
	// is dispatched yet, so fail definitely instead.
	// The lookup is a read, so retry it once in case Amp was briefly unreachable.
	if s.amp.Project(ctx, a.AmpKey, j.Project) != nil && s.amp.Project(ctx, a.AmpKey, j.Project) != nil {
		message = "Could not confirm Amp project " + j.Project + " for the review execution key: it may not exist, or Amp was unreachable. Check the repository's project mapping, then rerun."
		return
	}
	if err := s.checkpoint(ctx, j, "starting_thread"); err != nil {
		// No Amp dispatch occurred; let the finalizer close the known check.
		return
	}
	// Poll live state during long reviews, including missed close/draft events.
	pollCtx, stopPoll := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func(snapshot Job) {
		defer close(pollDone)
		for sleep(pollCtx, 10*time.Second) == nil {
			current, err := gh.current(pollCtx, snapshot)
			if err == nil && !current {
				s.mu.Lock()
				if r, ok := s.active[snapshot.ID]; ok {
					r.cancel()
				}
				s.mu.Unlock()
				return
			}
		}
	}(*j)
	stopWatch := sync.OnceFunc(func() { stopPoll(); <-pollDone })
	defer stopWatch()
	// The second reviewer can run alongside the first, so both lock j.
	var jm sync.Mutex
	onThread := func(second bool) func(string) error {
		return func(id string) error {
			jm.Lock()
			defer jm.Unlock()
			if !threadPattern.MatchString(id) {
				return errors.New("invalid Amp thread ID")
			}
			if !slices.ContainsFunc(j.Threads, func(t Thread) bool { return t.ID == id }) {
				j.Threads = append(j.Threads, Thread{ID: id})
			}
			phase := "reviewing"
			if second {
				phase = j.Phase
				if !slices.Contains(j.Escalation.Threads, id) {
					j.Escalation.Threads = append(j.Escalation.Threads, id)
				}
			}
			// Persist the thread even if a simultaneous cancellation revokes work.
			saveCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := s.update(saveCtx, j); err != nil {
				return err
			}
			if err := s.checkpoint(ctx, j, phase); err != nil {
				return err
			}
			if !second {
				_ = gh.link(ctx, *j, id) // Link failure is non-critical and never retried.
			}
			return nil
		}
	}
	onUsage := func(id string, u StreamUsage) {
		jm.Lock()
		defer jm.Unlock()
		// The finalizer persists this with the attempt's outcome.
		for i := range j.Threads {
			if t := &j.Threads[i]; t.ID == id {
				if t.Stream == nil {
					t.Stream = &StreamUsage{}
				}
				t.Stream.InputTokens += u.InputTokens
				t.Stream.OutputTokens += u.OutputTokens
				t.Stream.Turns += u.Turns
			}
		}
	}
	type outcome struct {
		text string
		err  error
	}
	var (
		secondDone   chan outcome
		secondResult *outcome
		cancelSecond = func() {}
	)
	// startSecond needs j.Escalation set and no concurrent writer to j. An
	// early start holds its own host slot, released when it finishes.
	startSecond := func(slot bool) {
		// Stop the second reviewer early enough to publish the first review,
		// and within its own limit so it cannot hold the check open for long.
		deadline := time.Now().Add(escalationLimit)
		if jobDeadline, ok := ctx.Deadline(); ok && jobDeadline.Add(-escalationReserve).Before(deadline) {
			deadline = jobDeadline.Add(-escalationReserve)
		}
		secondCtx, cancel := context.WithDeadline(ctx, deadline)
		cancelSecond, secondDone = cancel, make(chan outcome, 1)
		go func(snapshot Job) {
			var thread string
			record := onThread(true)
			text, err := s.amp.Execute(secondCtx, a.AmpKey, escalationMode, snapshot, func(id string) error { thread = id; return record(id) }, onUsage)
			// Stopping the CLI leaves the remote thread running; archiving
			// stops it now rather than after the first review publishes.
			// Cleanup still archives it if this fails.
			if errors.Is(secondCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil && thread != "" {
				archiveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				if s.amp.Archive(archiveCtx, a.AmpKey, thread) == nil {
					jm.Lock()
					for i := range j.Threads {
						if j.Threads[i].ID == thread {
							j.Threads[i].Archived = true
						}
					}
					jm.Unlock()
				}
				cancel()
			}
			if slot {
				s.slots.Release(1)
			}
			secondDone <- outcome{text, err}
		}(*j)
	}
	waitSecond := func() outcome {
		if secondResult == nil {
			o := <-secondDone
			secondResult = &o
			cancelSecond()
		}
		return *secondResult
	}
	// Every return waits for the second reviewer before the finalizer reads j.
	defer func() {
		if secondDone != nil {
			cancelSecond()
			waitSecond()
		}
	}()
	// Escalate only with time left to run the second reviewer and publish.
	timeToEscalate := func() bool {
		deadline, bounded := ctx.Deadline()
		return !bounded || time.Until(deadline) > escalationReserve+2*time.Minute
	}
	snapshot := *j
	// Start alongside the first reviewer only with a spare host slot;
	// otherwise a large diff escalates after the first review as usual. A
	// re-review whose previous review would not have escalated rarely does.
	previousEscalated := j.Previous == nil || escalate(Result{Findings: j.Previous.Findings})
	if changedLines(changed) >= earlyEscalationLines && previousEscalated && timeToEscalate() && s.slots.TryAcquire(1) {
		j.Escalation = &Escalation{Early: true}
		startSecond(true)
	}
	text, executeErr := s.amp.Execute(ctx, a.AmpKey, reviewMode, snapshot, onThread(false), onUsage)
	if executeErr != nil {
		if errors.Is(executeErr, errAmbiguous) {
			status = "unknown"
		}
		if errors.Is(executeErr, errCancelled) {
			status = "cancelled"
		}
		message = executeErr.Error()
		return
	}
	result, err := ParseResult(text)
	if err != nil {
		message = err.Error()
		return
	}
	result, conclusion, omitted := finalize(result, changed, j.FailOn)
	escalated := escalate(result) && (secondDone != nil || timeToEscalate())
	if escalated {
		// Save the first review so restart recovery can publish it alone.
		// The second reviewer only adds findings; if it fails, the first
		// review publishes unchanged and its thread is kept for cleanup.
		jm.Lock()
		j.Result, j.Conclusion, j.Omitted = &result, conclusion, omitted
		if j.Escalation == nil {
			j.Escalation = &Escalation{}
		}
		err := s.checkpoint(ctx, j, "escalating")
		jm.Unlock()
		if err != nil {
			return
		}
		if secondDone == nil {
			startSecond(false)
		}
	} else if secondDone != nil {
		// Started early but not needed: stop it. Cleanup archives its thread.
		cancelSecond()
	}
	var second outcome
	if secondDone != nil {
		second = waitSecond()
	}
	stopWatch()
	if ctx.Err() != nil {
		status, message = "cancelled", "Review cancelled, superseded, timed out or configuration changed."
		return
	}
	// The poll can miss a close in its last interval.
	current, err = gh.current(ctx, *j)
	if err != nil {
		message = err.Error()
		return
	}
	if !current {
		status, message = "cancelled", "PR is closed, draft, transferred or superseded."
		return
	}
	j.Conclusion, j.Omitted = conclusion, omitted
	if j.Escalation != nil && !escalated {
		j.Escalation.Unneeded = true
	}
	if escalated {
		var extra Result
		err := second.err
		if err == nil {
			extra, err = ParseResult(second.text)
		}
		if err != nil {
			j.Escalation.Error = err.Error()
		} else {
			extra, _, _ = finalize(extra, changed, j.FailOn)
			result, j.Escalation.Added = merge(result, extra)
			result, j.Conclusion, _ = finalize(result, changed, j.FailOn)
		}
	}
	j.Result = &result
	if err := s.checkpoint(ctx, j, "publishing"); err != nil {
		return
	}
	if err := gh.finish(ctx, *j, j.Conclusion, result.Summary); err != nil {
		status, message = "unknown", "GitHub result publication outcome unknown; annotations will not be replayed."
		if errors.Is(err, errGitHubRejected) {
			status, message = "failed", err.Error()
			gh = nil // Do not resend a rejected publication in the finalizer.
		}
		return
	}
	j.Status, j.Completed, j.Phase = "succeeded", time.Now().Unix(), "completed"
	if err := s.update(ctx, j); err != nil {
		j.Status = "unknown"
		status = "unknown"
	}
	return
}

// Reconcile checks only explicitly mapped/approved repositories, with bounded
// pages and ten new jobs per pass. It never cancels work using a stale listing.
func (s *Service) Reconcile(ctx context.Context) {
	s.mu.Lock()
	apps := s.config.apps()
	s.mu.Unlock()
	queued := 0
	for _, a := range apps {
		if !a.Enabled {
			continue
		}
		for repo := range a.Projects {
			if queued >= 10 || ctx.Err() != nil {
				return
			}
			if !a.allows(repo) {
				continue
			}
			gh, err := s.github.session(ctx, a, repo)
			if err != nil {
				continue
			}
			pulls, err := gh.openPulls(ctx)
			if err != nil {
				continue
			}
			for _, p := range pulls {
				updated, err := time.Parse(time.RFC3339, p.UpdatedAt)
				age := time.Since(updated)
				if err != nil || p.Draft || p.State != "open" || age < 5*time.Minute || age > 7*24*time.Hour {
					continue
				}
				j := p.job(repo, p.Base.Repo.ID)
				if !validJob(j) || j.RepositoryID != a.RepositoryID || !strings.EqualFold(p.Base.Repo.FullName, repo) {
					continue
				}
				j.Event, j.Delivery = "reconcile.missing_review", "reconcile:"+j.headKey()
				s.mu.Lock()
				current, ok := s.config.resolve(a.ID, a.InstallationID, repo)
				if ok && current.binding() == a.binding() {
					err = s.enqueue(ctx, a, j, true)
				} else {
					err = errors.New("configuration changed")
				}
				s.mu.Unlock()
				if err == nil {
					queued++
				}
				if queued >= 10 {
					return
				}
			}
		}
	}
}

// Maintain archives completed threads and records usage outside review slots.
// Unknown external writes stay unknown: recovery must not consume more credits.
func (s *Service) Maintain(ctx context.Context) error {
	jobs, err := s.list(ctx, "maintenance", 20)
	if err != nil {
		return err
	}
	count := 0
	for _, j := range jobs {
		if ctx.Err() != nil || count >= 20 {
			break
		}
		if j.Status == "queued" || j.Status == "running" {
			continue
		}
		count++
		if err := s.clean(ctx, j); err != nil {
			return err
		}
	}
	return nil
}

// Amp allows about 60 usage reads per hour per user, shared with anything else
// using the execution key, so a failed read waits rather than giving up.
var usageRetries = []time.Duration{15 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour}

// clean archives a finished review's threads and records their usage.
func (s *Service) clean(ctx context.Context, j Job) error {
	j.CleanupAt = time.Now().Unix()
	if err := s.update(ctx, &j); err != nil {
		return err
	}
	s.mu.Lock()
	a, ok := s.config.resolve(j.App, j.InstallationID, j.Repository)
	credential := j.ExecutionCredential
	if credential == "" {
		credential = j.App
	} // Pre-v2 jobs used an App-specific key.
	key := s.config.Credentials[credential]
	s.mu.Unlock()
	if key == "" || j.OwnerID != s.owner || hash(key) != j.ExecutionBinding {
		return nil
	}
	if j.Status == "unknown" {
		if !ok {
			return nil
		}
		if err := s.recover(ctx, a, key, &j); err != nil {
			return err
		}
		if j.Status == "unknown" || j.Status == "queued" {
			return nil
		}
	}
	for i := range j.Threads {
		t := &j.Threads[i]
		if !t.Archived {
			if err := s.amp.Archive(ctx, key, t.ID); err != nil {
				continue
			}
			t.Archived = true
			if err := s.update(ctx, &j); err != nil {
				return err
			}
		}
		if t.Usage == nil && t.UsageError == "" && time.Now().Unix() >= t.UsageRetryAt {
			usage, err := s.amp.Usage(ctx, key, t.ID)
			if err == nil {
				t.Usage = usage
			} else if t.UsageAttempts++; t.UsageAttempts > len(usageRetries) {
				t.UsageError = "Usage unavailable"
			} else {
				t.UsageRetryAt = time.Now().Add(usageRetries[t.UsageAttempts-1]).Unix()
			}
			if err := s.update(ctx, &j); err != nil {
				return err
			}
		}
	}
	return nil
}

// Cancel is an owner-only browser action; an active execution receives SIGTERM.
// Unknown work can only be resolved after the owner confirms the external state.
func (s *Service) Cancel(ctx context.Context, id string, acknowledge bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.get(ctx, id)
	if err != nil {
		return err
	}
	if j.Status != "queued" && j.Status != "running" && !(j.Status == "unknown" && acknowledge) {
		return fmt.Errorf("review is %s", j.Status)
	}
	if r, ok := s.active[id]; ok {
		r.cancel()
		return nil
	}
	j.Status, j.Completed, j.Error = "cancelled", time.Now().Unix(), "Cancelled by owner"
	if acknowledge {
		j.Error = "Owner acknowledged external outcome and stopped any old execution"
	}
	err = s.update(ctx, &j)
	if errors.Is(err, store.ErrReviewConflict) {
		return nil
	}
	return err
}

// CloseCheck closes an ended review's GitHub check that is still open, such
// as one left when the owner resolved an unknown outcome, which never touches
// GitHub. It reads the check first and sends only a cancellation, never findings.
func (s *Service) CloseCheck(ctx context.Context, id string) error {
	s.mu.Lock()
	j, err := s.get(ctx, id)
	var a App
	ok := false
	if err == nil {
		a, ok = s.config.resolve(j.App, j.InstallationID, j.Repository)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if j.Status != "failed" && j.Status != "cancelled" || j.CheckID == 0 {
		return fmt.Errorf("review is %s", j.Status)
	}
	if !ok || a.RepositoryID != j.RepositoryID {
		return errors.New("review not authorized")
	}
	gh, err := s.github.session(ctx, a, j.Repository)
	if err != nil {
		return err
	}
	var check checkRun
	if err := gh.request(ctx, "GET", fmt.Sprintf("/check-runs/%d", j.CheckID), nil, &check); err != nil {
		return err
	}
	if check.ID != j.CheckID || check.ExternalID != j.ID || check.HeadSHA != j.HeadSHA || check.App.ID != a.AppID {
		return errors.New("check does not belong to this review")
	}
	if check.Status == "completed" {
		return errors.New("GitHub check is already closed")
	}
	closing := j
	closing.Result = nil
	return gh.finish(ctx, closing, "cancelled", "This review had already ended; the owner closed its check from the gateway.")
}

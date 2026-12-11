package reviews

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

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
	jobs, err := s.decodeAll(s.store.QueuedReviews(ctx, 100))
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
	if blocker, err := s.Blocker(ctx); err != nil || blocker != nil {
		return nil, err
	}
	// A newer head of a PR under review waits: the running review notices it
	// is superseded and stops, and the PR never runs two reviews at once.
	busy := map[string]bool{}
	for _, r := range s.active {
		busy[r.pull] = true
	}
	i := slices.IndexFunc(jobs, func(j Job) bool { return !busy[j.pullKey()] })
	if i < 0 {
		return nil, nil
	}
	j, err := s.get(ctx, jobs[i].ID)
	if err != nil || j.Status != store.ReviewQueued {
		return nil, err
	}
	a, ok := s.authorized(j)
	if !ok {
		j.Status, j.Error, j.Completed = store.ReviewCancelled, "Review configuration changed or authorization revoked", time.Now().Unix()
		return nil, s.update(ctx, &j)
	}
	// Each cause is this job's own: a parent's deadline or error is a shutdown.
	timeoutCtx, cancelTimeout := context.WithTimeoutCause(ctx, jobTimeout(j), errTimedOut)
	jobCtx, cancelCause := context.WithCancelCause(timeoutCtx)
	// The cancel recorded in s.active is an explicit stop: owner
	// cancellation, revoked configuration or a superseded PR. A context keeps
	// only its first cause, so stop also records a stop after a shutdown.
	var stop atomic.Bool
	explicit := func() { stop.Store(true); cancelCause(errStopped) }
	release := func() { cancelCause(nil); cancelTimeout() }
	// preflight means no check exists yet; a requeued attempt keeps its check.
	j.Status, j.Phase = store.ReviewRunning, "preflight"
	if j.CheckID != 0 {
		j.Phase = "creating_check"
	}
	// An earlier interrupted attempt's end and message no longer apply.
	j.Completed, j.Error = 0, ""
	j.Attempts++
	j.Attempted = time.Now().UnixNano()
	if j.Started == 0 {
		j.Started = j.Attempted
	}
	if err := s.update(ctx, &j); err != nil {
		release()
		return nil, err
	}
	s.active[j.ID] = activeReview{pull: j.pullKey(), cancel: explicit}
	return func() error {
		defer s.slots.Release(1)
		defer func() { release(); s.mu.Lock(); delete(s.active, j.ID); s.mu.Unlock() }()
		if err := s.review(jobCtx, a, &j, &stop); err != nil {
			return err
		}
		// Archive a published review straight away: its orb otherwise keeps
		// billing until the next maintenance pass. That includes a failed second
		// reviewer, which archiving stops. Other outcomes, whose remote thread
		// may still be working, and shutdown stay with maintenance.
		if j.Status != store.ReviewSucceeded || ctx.Err() != nil {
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

// closeCheck closes j's check with the conclusion matching status, failed or
// cancelled, and never its findings, which a failed publication may have left
// in j. It checkpoints first, so a lost close is confirmed by recovery rather
// than resent; with authorize, the checkpoint also requires the review still
// be authorized. It returns the outcome to record: status once closed, failed
// on a definite rejection and unknown when the close may have reached GitHub.
func (s *Service) closeCheck(ctx context.Context, gh *githubSession, j *Job, status, message string, authorize bool) (string, string, error) {
	var err error
	if authorize {
		err = s.checkpoint(ctx, j, "finishing")
	} else {
		j.Phase = "finishing"
		err = s.update(ctx, j)
	}
	if err != nil {
		return "", "", err
	}
	conclusion := "failure"
	if status == store.ReviewCancelled {
		conclusion = "cancelled"
	}
	closing := *j
	closing.Result = nil
	if err := gh.finish(ctx, closing, conclusion, message); err != nil {
		if errors.Is(err, errGitHubRejected) {
			return store.ReviewFailed, err.Error(), nil
		}
		return store.ReviewUnknown, err.Error(), nil
	}
	return status, message, nil
}

// publish sends j's result to its check once the review is still authorized.
// It checkpoints first, so a lost publication is confirmed by recovery and
// its annotations are never resent. It returns the outcome to record:
// succeeded, failed on a definite rejection, or unknown when the result may
// have reached GitHub. An error, such as errUnauthorized, means nothing was sent.
func (s *Service) publish(ctx context.Context, gh *githubSession, j *Job) (string, string, error) {
	if err := s.checkpoint(ctx, j, "publishing"); err != nil {
		return "", "", err
	}
	if err := gh.finish(ctx, *j, j.Conclusion, j.Result.Summary); err != nil {
		if errors.Is(err, errGitHubRejected) {
			return store.ReviewFailed, err.Error(), nil
		}
		return store.ReviewUnknown, "GitHub result publication outcome unknown; annotations will not be replayed.", nil
	}
	return store.ReviewSucceeded, "", nil
}

func (s *Service) review(ctx context.Context, a App, j *Job, stop *atomic.Bool) (persistErr error) {
	j.Escalation = nil
	status, message := store.ReviewFailed, "Review could not complete. Inspect its gateway history before rerunning."
	var gh *githubSession
	// rejected means GitHub definitely refused the publication: do not resend.
	rejected := false
	defer func() {
		finishCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		// From here a stop cannot change the outcome, so Cancel must not
		// report one: it tells the owner the review is finishing instead.
		s.mu.Lock()
		stopped := stop.Load()
		// The entry stays until the run ends, so the account's slot and
		// pull request stay claimed while the CLI is reaped.
		if r, ok := s.active[j.ID]; ok {
			r.cancel = nil
			s.active[j.ID] = r
		}
		s.mu.Unlock()
		if j.Status == store.ReviewSucceeded {
			return
		}
		if ctx.Err() != nil {
			// Only an explicit stop and this job's deadline decide the review.
			// Anything else ended the worker: a deploy cancels it, and a
			// failure elsewhere in Run cancels it with that error as the cause.
			shutdown := !stopped && !errors.Is(context.Cause(ctx), errTimedOut)
			// A timeout may still publish a saved first review; nothing else
			// that a stop or timeout ended may publish later.
			keepFirst := j.Phase == "escalating" && j.Result != nil && !stopped
			if status != store.ReviewUnknown {
				status, message = store.ReviewCancelled, "Review cancelled, superseded, timed out or configuration changed."
				// A shutdown, such as a deploy, decides nothing about the review:
				// recovery requeues undispatched work and publishes a review once
				// its threads stop. Unless explicitly stopped, likewise keep a
				// saved first review recoverable.
				// A check whose creation failed definitely stays closed.
				if shutdown && (j.Phase != "creating_check" || j.CheckID != 0) {
					status, message = store.ReviewUnknown, "Interrupted by a gateway restart; recovery finishes the review once its threads stop."
				} else if keepFirst {
					status, message = store.ReviewUnknown, "Interrupted during the second review; recovery publishes the first review once its threads stop."
				}
			} else if !shutdown && !keepFirst {
				message = "Stopped or timed out while Amp was running; recovery stops its thread and closes the check."
			}
			j.Stopped = !shutdown && !keepFirst
		}
		// If publishing might have succeeded, do not overwrite it or replay
		// annotations. Leave a visible unknown outcome for recovery/operator.
		// A requeued attempt already has a check, which it must close even if
		// it ended before opening its own GitHub session.
		if status != store.ReviewUnknown && j.CheckID != 0 && !rejected && gh == nil {
			var err error
			if gh, err = s.github.session(finishCtx, a, j.Repository); err != nil && !errors.Is(err, errGitHubRejected) {
				status, message = store.ReviewUnknown, "Could not reach GitHub to close the review's check; recovery closes it."
			}
		}
		// Configuration may have been revoked: close the check anyway.
		if status != store.ReviewUnknown && j.CheckID != 0 && !rejected && gh != nil {
			if status, message, persistErr = s.closeCheck(finishCtx, gh, j, status, message, false); persistErr != nil {
				return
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
		status, message = store.ReviewCancelled, "PR is closed, draft, transferred or superseded."
		return
	}
	if j.CheckID == 0 {
		if err := s.checkpoint(ctx, j, "creating_check"); err != nil {
			return
		}
		j.CheckID, err = gh.createCheck(ctx, *j)
		if err != nil {
			status, message = store.ReviewUnknown, "GitHub check creation outcome unknown; no automatic retry."
			if errors.Is(err, errGitHubRejected) {
				status, message = store.ReviewFailed, err.Error()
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
				if r, ok := s.active[snapshot.ID]; ok && r.cancel != nil {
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
			status = store.ReviewUnknown
		}
		if errors.Is(executeErr, errCancelled) {
			status = store.ReviewCancelled
		}
		message = executeErr.Error()
		return
	}
	result, err := ParseResult(text)
	if err != nil {
		message = err.Error()
		return
	}
	result, conclusion, omitted := Finalize(result, changed, j.FailOn)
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
		status, message = store.ReviewCancelled, "Review cancelled, superseded, timed out or configuration changed."
		return
	}
	// The poll can miss a close in its last interval.
	current, err = gh.current(ctx, *j)
	if err != nil {
		message = err.Error()
		return
	}
	if !current {
		status, message = store.ReviewCancelled, "PR is closed, draft, transferred or superseded."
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
			extra, _, _ = Finalize(extra, changed, j.FailOn)
			result, j.Escalation.Added = merge(result, extra)
			result, j.Conclusion, _ = Finalize(result, changed, j.FailOn)
		}
	}
	j.Result = &result
	published, text, err := s.publish(ctx, gh, j)
	if err != nil {
		return
	}
	if published != store.ReviewSucceeded {
		status, message, rejected = published, text, published == store.ReviewFailed
		return
	}
	j.Status, j.Completed, j.Phase, j.Error = store.ReviewSucceeded, time.Now().Unix(), "completed", ""
	if err := s.update(ctx, j); err != nil {
		j.Status = store.ReviewUnknown
		status = store.ReviewUnknown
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
	jobs, err := s.decodeAll(s.store.MaintenanceReviews(ctx, 20))
	if err != nil {
		return err
	}
	// Settle pending acceptances first, within one read budget, so slow
	// cleanup cannot spend it. A pass that runs out starts the next one at
	// the first claim it skipped, so a slow claim cannot starve later ones.
	batch := len(jobs) // cleanup never takes on the extra claim read below
	var pending []int
	for i, j := range jobs {
		if j.Accepted != nil && j.Accepted.Pending && j.Status != store.ReviewQueued && j.Status != store.ReviewRunning {
			pending = append(pending, i)
		}
	}
	s.mu.Lock()
	next := s.acceptNext
	s.mu.Unlock()
	switch at := slices.IndexFunc(pending, func(i int) bool { return jobs[i].ID == next }); {
	case at > 0:
		pending = append(pending[at:], pending[:at]...)
	case at < 0 && next != "":
		// The skipped claim may sit in another cleanup batch: read it first
		// anyway, without adding it to this batch's cleanup.
		if j, err := s.get(ctx, next); err == nil && j.Accepted != nil && j.Accepted.Pending {
			jobs = append(jobs, j)
			pending = append([]int{len(jobs) - 1}, pending...)
		}
	}
	read, cancel := context.WithTimeout(ctx, acceptRead)
	defer cancel()
	skipped := ""
	for _, i := range pending {
		if read.Err() != nil {
			if skipped == "" {
				skipped = jobs[i].ID
			}
			continue
		}
		if err := s.checkAcceptance(ctx, read, jobs[i]); err != nil {
			return err
		}
		if jobs[i], err = s.get(ctx, jobs[i].ID); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.acceptNext = skipped
	s.mu.Unlock()
	count := 0
	for _, j := range jobs[:batch] {
		if ctx.Err() != nil || count >= 20 {
			break
		}
		if j.Status == store.ReviewQueued || j.Status == store.ReviewRunning {
			continue
		}
		count++
		if err := s.clean(ctx, j); err != nil {
			return err
		}
	}
	return nil
}

// jobTimeout is a review's own time limit. A variable only so tests can shorten it.
var jobTimeout = func(j Job) time.Duration { return time.Duration(j.TimeoutMinutes) * time.Minute }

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
	if j.Status == store.ReviewUnknown {
		if !ok {
			return nil
		}
		if err := s.recover(ctx, a, key, &j); err != nil {
			return err
		}
		if j.Status == store.ReviewUnknown || j.Status == store.ReviewQueued {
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
	if j.Status != store.ReviewQueued && j.Status != store.ReviewRunning && !(j.Status == store.ReviewUnknown && acknowledge) {
		return fmt.Errorf("review is %s", j.Status)
	}
	if r, ok := s.active[id]; ok {
		if r.cancel == nil {
			return ErrFinishing
		}
		r.cancel()
		return nil
	}
	j.Status, j.Completed, j.Error = store.ReviewCancelled, time.Now().Unix(), "Cancelled by owner"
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
		a, ok = s.config.ownsCheck(j)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if j.Status != store.ReviewFailed && j.Status != store.ReviewCancelled || j.CheckID == 0 {
		return fmt.Errorf("review is %s", j.Status)
	}
	if !ok {
		return errors.New("review not authorized")
	}
	gh, err := s.github.session(ctx, a, j.Repository)
	if err != nil {
		return err
	}
	check, err := gh.check(ctx, a, j)
	if err != nil {
		return err
	}
	if check.Status == "completed" {
		return errors.New("GitHub check is already closed")
	}
	closing := j
	closing.Result = nil
	return gh.finish(ctx, closing, "cancelled", "This review had already ended; the owner closed its check from the gateway.")
}

// Accept passes a blocking review's check for its head, naming who accepted
// the findings and why. It only applies while the PR is still at that head,
// so a new commit gets a normal review that is not accepted.
func (s *Service) Accept(ctx context.Context, id, by, reason string) error {
	reason = strings.TrimSpace(reason)
	if by == "" || reason == "" || utf8.RuneCountInString(reason) > MaxReason {
		return ErrReason
	}
	s.mu.Lock()
	j, err := s.get(ctx, id)
	var a App
	ok := false
	if err == nil {
		a, ok = s.config.ownsCheck(j)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if j.Status != store.ReviewSucceeded || j.Conclusion != "failure" || j.Result == nil || j.CheckID == 0 || j.Accepted != nil {
		return errors.New("review has no blocking findings to accept")
	}
	if !ok {
		return errors.New("review not authorized")
	}
	gh, err := s.github.session(ctx, a, j.Repository)
	if err != nil {
		return err
	}
	if current, err := gh.current(ctx, j); err != nil || !current {
		return errors.Join(err, errors.New("pull request has moved on from this review"))
	}
	if check, err := gh.check(ctx, a, j); err != nil || check.Status != "completed" {
		return errors.Join(err, errors.New("GitHub check is not closed"))
	}
	// Claim the acceptance as pending before writing to GitHub, so a lost
	// response or a second submission never leaves the two disagreeing.
	j.Accepted = &Acceptance{By: by, Reason: reason, At: time.Now().Unix(), Pending: true}
	s.mu.Lock()
	err = s.update(ctx, &j)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	// A closed browser must not stop the write halfway; it is sent once.
	write, cancel := context.WithTimeout(context.WithoutCancel(ctx), acceptWrite)
	defer cancel()
	err = gh.accept(write, j, j.Accepted)
	switch {
	case err == nil:
		return s.settleAcceptance(write, id, j.Accepted.At, true)
	case errors.Is(err, errGitHubRejected):
		return errors.Join(err, s.settleAcceptance(write, id, j.Accepted.At, false))
	default:
		// The update may still land: maintenance reads the check back.
		return err
	}
}

// acceptWrite bounds the one acceptance write, and acceptRead all of one
// maintenance pass's reads of pending acceptances' checks. acceptSettle is
// how long after the claim a check still failing proves the write was lost.
// The last two are variables only so tests can shorten them.
const acceptWrite = 30 * time.Second

var acceptRead, acceptSettle = 10 * time.Second, 5 * time.Minute

// settleAcceptance confirms or releases a pending acceptance. Cleanup can
// save the review concurrently, so a lost revision race reloads and retries
// the local write while the same claim is still pending; GitHub is never
// written again.
func (s *Service) settleAcceptance(ctx context.Context, id string, claimed int64, applied bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for range 3 {
		j, err := s.get(ctx, id)
		if err != nil || j.Accepted == nil || !j.Accepted.Pending || j.Accepted.At != claimed {
			return err
		}
		if applied {
			j.Accepted.Pending = false
		} else {
			j.Accepted = nil
		}
		if err = s.update(ctx, &j); !errors.Is(err, store.ErrReviewConflict) {
			return err
		}
	}
	return store.ErrReviewConflict
}

// checkAcceptance reads a pending acceptance's check: a neutral check
// confirms it, and a failing one read after the settle period releases it
// so the owner can try again. Unreadable checks stay pending.
// read limits only the GitHub calls, sharing one budget across a maintenance
// pass; the local settlement uses ctx, so a spent budget never fails it.
func (s *Service) checkAcceptance(ctx, read context.Context, j Job) error {
	s.mu.Lock()
	a, ok := s.config.ownsCheck(j)
	s.mu.Unlock()
	if !ok || read.Err() != nil {
		return nil
	}
	gh, err := s.github.session(read, a, j.Repository)
	if err != nil {
		return nil
	}
	// Only a read that started after the settle period can prove a lost
	// write: an earlier read may predate a write that landed since.
	settled := time.Since(time.Unix(j.Accepted.At, 0)) >= acceptSettle
	check, err := gh.check(read, a, j)
	switch {
	case err != nil:
		return nil
	case check.Conclusion == "neutral":
		return s.settleAcceptance(ctx, j.ID, j.Accepted.At, true)
	case settled && check.Status == "completed":
		return s.settleAcceptance(ctx, j.ID, j.Accepted.At, false)
	}
	return nil
}

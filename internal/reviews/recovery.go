package reviews

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

type checkRun struct {
	ID                 int64
	ExternalID         string `json:"external_id"`
	HeadSHA            string `json:"head_sha"`
	Status, Conclusion string
	App                struct{ ID int64 }
}

// launchSettle lets a create request still in flight when the CLI exited
// reach Amp before recovery lists threads. A variable only so tests can shorten it.
var launchSettle = time.Minute

// recoverLaunch resolves a launch that ended before the stream named a thread,
// such as a CLI that exited on a bad project, key or network. Amp's thread
// list decides it: a thread with the job's title is recorded for the usual
// recovery; none, in a listing that reaches back past the launch, means no
// review ran, so the job fails and the account resumes.
func (s *Service) recoverLaunch(ctx context.Context, gh *githubSession, key string, j *Job, closed bool) error {
	if j.Completed == 0 {
		// A crash left no end time: start the settling wait from now.
		j.Completed = time.Now().Unix()
		return s.update(ctx, j)
	}
	if time.Since(time.Unix(j.Completed, 0)) < launchSettle {
		return nil
	}
	// Launches before job titles were unique used the bare title; treat any
	// such thread active since the launch as possibly this job's.
	titles := []string{launchTitle(*j), "Review " + j.String()}
	ids, covered, err := s.amp.Launched(ctx, key, titles, time.Unix(0, j.Started))
	if err != nil {
		return nil
	}
	if len(ids) > 0 {
		for _, id := range ids {
			j.Threads = append(j.Threads, Thread{ID: id})
		}
		return s.update(ctx, j)
	}
	if !covered {
		return nil
	}
	message := "Amp did not start this review: no thread was created. Rerun it once the cause is fixed."
	if !closed {
		// Checkpoint first: a lost close is confirmed on a later pass, not resent.
		j.Phase = "finishing"
		if err := s.update(ctx, j); err != nil {
			return err
		}
		closing := *j
		closing.Result = nil
		if err := gh.finish(ctx, closing, "failure", message); err != nil {
			if !errors.Is(err, errGitHubRejected) {
				return nil
			}
			message = err.Error()
		}
	}
	j.Status, j.Error, j.Completed = "failed", message, time.Now().Unix()
	return s.update(ctx, j)
}

// recoverAnswer reads the first reviewer's final answer from its stopped
// thread into j, ready to publish. done means it resolved the job otherwise:
// a thread that ended without valid review JSON fails it. A thread export
// that cannot be read leaves j for a later pass.
func (s *Service) recoverAnswer(ctx context.Context, gh *githubSession, key string, j *Job) (bool, error) {
	first := slices.IndexFunc(j.Threads, func(t Thread) bool {
		return j.Escalation == nil || !slices.Contains(j.Escalation.Threads, t.ID)
	})
	if first < 0 {
		return true, nil
	}
	text, err := s.amp.Answer(ctx, key, j.Threads[first].ID)
	if err != nil {
		return true, nil
	}
	result, err := ParseResult(text)
	if err != nil {
		// Checkpoint first: a lost close is confirmed on a later pass, not resent.
		j.Phase = "finishing"
		if err := s.update(ctx, j); err != nil {
			return true, err
		}
		message := "The review was interrupted, and its thread ended without a valid review. Rerun it."
		closing := *j
		closing.Result = nil
		if err := gh.finish(ctx, closing, "failure", message); err != nil {
			if !errors.Is(err, errGitHubRejected) {
				return true, nil
			}
			message = err.Error()
		}
		j.Status, j.Error, j.Completed = "failed", message, time.Now().Unix()
		return true, s.update(ctx, j)
	}
	changed, err := gh.changed(ctx, *j)
	if err != nil {
		return true, nil
	}
	result, j.Conclusion, j.Omitted = finalize(result, changed, j.FailOn)
	j.Result = &result
	return false, nil
}

// Recovery reads external state; it never blindly replays a check creation,
// annotation append or Amp launch. Only pre-dispatch checkpoints requeue.
func (s *Service) recover(ctx context.Context, a App, key string, j *Job) error {
	s.mu.Lock()
	_, authorized := s.authorized(*j)
	s.mu.Unlock()
	if !authorized {
		return nil
	}
	if j.Phase == "preflight" {
		j.Status = "queued"
		if j.Attempts >= 3 {
			j.Status, j.Error, j.Completed = "failed", "Restart recovery attempts exhausted", time.Now().Unix()
		}
		return s.update(ctx, j)
	}
	gh, err := s.github.session(ctx, a, j.Repository)
	if err != nil {
		return nil
	}
	if j.CheckID == 0 && j.Phase == "creating_check" {
		for page := 1; page <= 10; page++ {
			var response struct {
				Checks []checkRun `json:"check_runs"`
			}
			if gh.request(ctx, "GET", fmt.Sprintf("/commits/%s/check-runs?filter=all&per_page=100&page=%d", j.HeadSHA, page), nil, &response) != nil {
				return nil
			}
			for _, check := range response.Checks {
				if check.ExternalID == j.ID && check.App.ID == a.AppID && check.HeadSHA == j.HeadSHA {
					j.CheckID = check.ID
					break
				}
			}
			if j.CheckID != 0 || len(response.Checks) < 100 {
				break
			}
		}
		if j.CheckID != 0 { // No Amp dispatch occurred before this checkpoint.
			j.Status = "queued"
			if j.Attempts >= 3 {
				j.Status = "unknown"
			}
			return s.update(ctx, j)
		}
	}
	if j.CheckID == 0 {
		return nil
	}
	var check checkRun
	if gh.request(ctx, "GET", fmt.Sprintf("/check-runs/%d", j.CheckID), nil, &check) != nil {
		return nil
	}
	if check.ID != j.CheckID || check.ExternalID != j.ID || check.HeadSHA != j.HeadSHA || check.App.ID != a.AppID {
		return nil
	}
	if j.Phase == "starting_thread" && len(j.Threads) == 0 {
		return s.recoverLaunch(ctx, gh, key, j, check.Status == "completed")
	}
	if check.Status != "completed" {
		// A PR merged or closed mid-review leaves an ambiguous execution
		// that would otherwise pause the account. Once the PR can no longer
		// use this review and Amp shows every thread stopped, nothing can
		// still spend credits or publish; close the check as cancelled.
		// A restart during escalation already saved the first review; once
		// every thread has stopped, publish it alone. Any other restart, such
		// as a deploy, leaves the review running remotely: once its threads
		// stop, publish the first reviewer's answer.
		if j.Phase != "starting_thread" && j.Phase != "reviewing" && j.Phase != "escalating" || len(j.Threads) == 0 {
			return nil
		}
		current, err := gh.current(ctx, *j)
		if err != nil {
			return nil
		}
		publish := current && j.Phase == "escalating" && j.Result != nil
		answer := current && !publish
		// The CLI detaches on SIGTERM, leaving the remote thread working.
		// Archiving it stops its executor: do so once the PR can no longer use
		// the review, or when an answer is still pending past the job timeout.
		expired := time.Since(time.Unix(0, j.Started)) > time.Duration(j.TimeoutMinutes)*time.Minute
		running, archived := false, false
		for i := range j.Threads {
			t := &j.Threads[i]
			stopped, err := s.amp.Stopped(ctx, key, t.ID)
			if err == nil && !stopped && !t.Archived && (!answer || expired) && s.amp.Archive(ctx, key, t.ID) == nil {
				t.Archived, archived = true, true
			}
			running = running || err != nil || !stopped
		}
		if archived {
			if err := s.update(ctx, j); err != nil {
				return err
			}
		}
		if running { // Confirm on a later pass that the threads stopped.
			return nil
		}
		if answer {
			if done, err := s.recoverAnswer(ctx, gh, key, j); done || err != nil {
				return err
			}
			publish = true
		}
		if publish {
			// Thread checks can take a while: re-check that the integration is
			// still enabled and the PR still current right before publishing.
			s.mu.Lock()
			_, ok := s.authorized(*j)
			s.mu.Unlock()
			if !ok {
				return nil
			}
			if current, err = gh.current(ctx, *j); err != nil {
				return nil
			}
			publish = current
		}
		if publish {
			// Checkpoint first: an ambiguous publication is confirmed by the
			// publishing branch below on a later pass, never resent.
			if j.Escalation != nil {
				j.Escalation.Error = "Gateway restarted during the review; published the first review alone."
			}
			if err := s.checkpoint(ctx, j, "publishing"); err != nil {
				if errors.Is(err, errUnauthorized) {
					return nil // Paused or reconfigured: publish nothing.
				}
				return err
			}
			if err := gh.finish(ctx, *j, j.Conclusion, j.Result.Summary); err != nil {
				if !errors.Is(err, errGitHubRejected) {
					return nil
				}
				j.Status, j.Error, j.Completed = "failed", err.Error(), time.Now().Unix()
				return s.update(ctx, j)
			}
			j.Status, j.Phase, j.Error, j.Completed = "succeeded", "completed", "", time.Now().Unix()
			return s.update(ctx, j)
		}
		// Checkpoint first: a lost close is confirmed below on a later pass
		// rather than resent.
		j.Phase = "finishing"
		if err := s.update(ctx, j); err != nil {
			return err
		}
		status, message := "cancelled", "PR closed, draft or superseded during review; Amp thread confirmed stopped."
		closing := *j
		closing.Result = nil
		if err := gh.finish(ctx, closing, "cancelled", message); err != nil {
			if !errors.Is(err, errGitHubRejected) {
				return nil
			}
			// Definite rejection: the check stays open, so record a failure.
			status, message = "failed", err.Error()
		}
		j.Status, j.Error, j.Completed = status, message, time.Now().Unix()
		return s.update(ctx, j)
	}
	if (j.Phase == "publishing" || j.Phase == "completed") && j.Result != nil && check.Conclusion == j.Conclusion {
		j.Status, j.Phase, j.Error, j.Completed = "succeeded", "completed", "", time.Now().Unix()
		return s.update(ctx, j)
	}
	if j.Phase == "finishing" && (check.Conclusion == "failure" || check.Conclusion == "cancelled") {
		j.Status = "failed"
		if check.Conclusion == "cancelled" {
			j.Status = "cancelled"
		}
		j.Completed = time.Now().Unix()
		return s.update(ctx, j)
	}
	return nil
}

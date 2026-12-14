package gateway

import (
	"context"
	"crypto/rand"
	"log/slog"
	"time"
)

func (g *Gateway) signalPush() {
	select {
	case g.pushReady <- struct{}{}:
	default:
	}
}

// One worker orders badge and ActivityKit updates per account. Only a new
// committed request can ring the phone; reconciliation never replays alerts.
func (g *Gateway) deliverPush(ctx context.Context) {
	var last *phoneDevice
	var count int
	var timestamp, nextInterruption int64
	var lastUrgent bool
	for {
		var id string
		select {
		case <-ctx.Done():
			return
		case id = <-g.store.Pending():
		case <-g.pushReady:
		}
		g.phoneMu.Lock()
		d := g.phone
		g.phoneMu.Unlock()
		if d == nil || d.Token == "" {
			last = nil
			continue
		}
		now := time.Now().Unix()
		pending, err := g.phoneInbox(ctx, now)
		if err != nil {
			continue
		}
		var expires, freshUntil int64
		var requested, urgent bool
		for _, o := range pending {
			urgent = urgent || o.Urgent
			if o.ID == id {
				requested = o.Urgent
				expires = o.Expires
				freshUntil = o.Created + 3600
			}
		}
		if !d.Alerts {
			if expires != 0 {
				pushResult(ctx, g.apns.send(ctx, d.Token, expires))
			}
			continue
		}
		n := len(pending)
		changed := last == nil || last.Token != d.Token || count != n || lastUrgent != urgent
		aps := map[string]any{"badge": n}
		payload := map[string]any{"aps": aps}
		if expires != 0 {
			aps["alert"] = approvalAlert
			payload["review"] = g.store.PhoneReference(d.Code, id)
			if (d.TimeSensitive == "always" || d.TimeSensitive == "requested" && requested) && now < freshUntil && now >= nextInterruption {
				nextInterruption = now + 60
				aps["interruption-level"] = "time-sensitive"
				expires = min(expires, freshUntil)
			}
		} else if !changed {
			payload = nil
		}
		if payload != nil {
			pushResult(ctx, g.apns.post(ctx, d.Token, expires, "alert", payload))
		}
		// ActivityKit orders events at second granularity, including rapid decisions.
		if changed || last.UpdateToken != d.UpdateToken || last.StartToken != d.StartToken || (expires != 0 && now >= d.Started+8*3600) {
			timestamp = max(now, timestamp+1)
			pushResult(ctx, g.syncActivity(ctx, d, n, urgent, timestamp))
		}
		last, count, lastUrgent = d, n, urgent
	}
}

func pushResult(ctx context.Context, err error) {
	if err != nil && ctx.Err() == nil {
		slog.Warn("iPhone notification failed", "error", err)
	}
}

// Reserve one session before contacting APNs. A delayed update token from a
// previous session must never take over the current activity.
func (g *Gateway) syncActivity(ctx context.Context, d *phoneDevice, count int, urgent bool, now int64) error {
	aps := map[string]any{"timestamp": now, "content-state": map[string]any{"count": count, "urgent": urgent}}
	token := d.UpdateToken
	next := *d
	switch {
	case count == 0 || d.StartToken == "":
		if d.ActivityID == "" {
			return nil
		}
		next.ActivityID, next.UpdateToken, next.Started = "", "", 0
		aps["event"], aps["dismissal-date"] = "end", now-60
	case d.ActivityID == "" || now >= d.Started+8*3600:
		next.ActivityID, next.UpdateToken, next.Started = rand.Text(), "", now
		token = d.StartToken
		aps["event"], aps["attributes-type"], aps["input-push-token"] = "start", "ApprovalAttributes", 1
		aps["attributes"] = map[string]string{"session": next.ActivityID}
		aps["alert"] = map[string]string{"title": "Gateway", "body": approvalAlert}
		aps["interruption-level"] = "passive"
	default:
		aps["event"] = "update"
	}
	if next.ActivityID != d.ActivityID {
		g.phoneMu.Lock()
		if g.phone != d {
			g.phoneMu.Unlock()
			return nil
		}
		err := g.savePhone(ctx, &next, "")
		g.phoneMu.Unlock()
		if err != nil {
			return err
		}
	}
	if token == "" {
		return nil
	}
	aps["stale-date"] = now + 3600
	return g.apns.post(ctx, token, 0, "liveactivity", map[string]any{"aps": aps})
}

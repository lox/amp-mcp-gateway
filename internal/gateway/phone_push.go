package gateway

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
)

func (g *Gateway) signalPush() {
	select {
	case g.pushReady <- struct{}{}:
	default:
	}
}

// Scope APNs identifiers to this pairing. Requests without a verified thread
// must never collapse into a shared empty thread.
func (d *phoneDevice) alertGroup(o store.OperationSummary) string {
	if o.AmpThreadID == "" {
		return digest([]any{d.Read, "request", o.ID})
	}
	return digest([]any{d.Read, "thread", o.AmpThreadID})
}

type phoneAlert struct {
	group, id           string
	count               int
	expires, freshUntil int64
	urgent              bool
}

// Count the whole pending thread but only newly committed requests can
// trigger an interruption. Input is newest first.
func (d *phoneDevice) alertsFor(pending []store.OperationSummary, fresh map[string]bool) []phoneAlert {
	var alerts []phoneAlert
	groups := make(map[string]int)
	for _, o := range pending {
		if !fresh[o.ID] {
			continue
		}
		group := d.alertGroup(o)
		i, ok := groups[group]
		if !ok {
			i = len(alerts)
			groups[group] = i
			alerts = append(alerts, phoneAlert{group: group, id: o.ID, expires: o.Expires, freshUntil: o.Created + 3600})
		}
		if o.Urgent && !alerts[i].urgent {
			alerts[i].urgent = true
			alerts[i].freshUntil = o.Created + 3600
		}
	}
	if d.Grouped {
		for _, o := range pending {
			if i, ok := groups[d.alertGroup(o)]; ok {
				alerts[i].count++
			}
		}
	}
	return alerts
}

// A fixed window bounds latency even when requests keep arriving. Re-read
// registration afterwards so a revoked phone never receives the batch.
func (g *Gateway) pushBatch(ctx context.Context, id string) (*phoneDevice, map[string]bool) {
	g.phoneMu.Lock()
	d := g.phone
	g.phoneMu.Unlock()
	if id == "" || d == nil || d.Token == "" {
		return d, nil
	}
	fresh := map[string]bool{id: true}
	if !d.Grouped {
		return d, fresh
	}
	deadline := time.After(time.Second)
	for {
		select {
		case <-ctx.Done():
			return nil, nil
		case next := <-g.store.Pending():
			fresh[next] = true
		case <-deadline:
			g.phoneMu.Lock()
			defer g.phoneMu.Unlock()
			if g.phone == nil || g.phone.Code != d.Code {
				return nil, nil
			}
			return g.phone, fresh
		}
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
			select {
			case id = <-g.store.Pending():
			default:
			}
		}
		d, fresh := g.pushBatch(ctx, id)
		if d == nil || d.Token == "" {
			last = nil
			continue
		}
		now := time.Now().Unix()
		pending, err := g.phoneInbox(ctx, now)
		if err != nil {
			continue
		}
		alerts := d.alertsFor(pending, fresh)
		var urgent bool
		var nextGroup string
		var added int
		for _, o := range pending {
			if nextGroup == "" || o.Urgent && !urgent {
				nextGroup = d.alertGroup(o)
			}
			urgent = urgent || o.Urgent
			if fresh[o.ID] {
				added++
			}
		}
		if !d.Alerts {
			for _, a := range alerts {
				pushResult(ctx, g.apns.send(ctx, d.Token, a.expires))
			}
			continue
		}
		n := len(pending)
		changed := last == nil || last.Token != d.Token || count != n || lastUrgent != urgent
		start := n > 0 && d.StartToken != "" && (d.ActivityID == "" || now >= d.Started+8*3600)
		// A decision can coincide with a new approval and leave the badge unchanged.
		refresh := d.Grouped && count+added > n
		var started, sentAlert bool
		for _, a := range alerts {
			level := "active"
			if (d.TimeSensitive == "always" || d.TimeSensitive == "requested" && a.urgent) && now < a.freshUntil && now >= nextInterruption {
				nextInterruption = now + 60
				level = "time-sensitive"
				a.expires = min(a.expires, a.freshUntil)
			}
			// Apple requires an alert on push-to-start. It takes the place
			// of the banner for the thread that Review next will open.
			if d.Grouped && start && a.group == nextGroup {
				timestamp = max(now, timestamp+1)
				started = true
				err := g.syncActivity(ctx, d, n, urgent, timestamp, level, a.expires)
				if err == nil {
					continue
				}
				pushResult(ctx, err)
			}
			aps := map[string]any{"badge": n, "alert": approvalAlert}
			if refresh && !sentAlert {
				aps["content-available"] = 1
			}
			if level == "time-sensitive" {
				aps["interruption-level"] = level
			}
			payload := map[string]any{"aps": aps}
			if d.Grouped {
				aps["thread-id"] = a.group
			}
			if a.count > 1 {
				aps["alert"] = fmt.Sprintf("%d approvals waiting in one thread.", a.count)
			} else {
				payload["review"] = g.store.PhoneReference(d.Code, a.id)
			}
			g.postPhoneAlert(ctx, d, a.expires, payload)
			sentAlert = true
		}
		if !sentAlert && (changed || refresh) {
			aps := map[string]any{"badge": n}
			if refresh {
				aps["content-available"] = 1
			}
			g.postPhoneAlert(ctx, d, 0, map[string]any{"aps": aps})
		}
		// ActivityKit orders events at second granularity, including rapid decisions.
		if !started && (changed || last.UpdateToken != d.UpdateToken || last.StartToken != d.StartToken || (len(alerts) > 0 && start)) {
			timestamp = max(now, timestamp+1)
			pushResult(ctx, g.syncActivity(ctx, d, n, urgent, timestamp, "passive", 0))
		}
		last, count, lastUrgent = d, n, urgent
	}
}

// A previous APNs send in this batch may have blocked through a revocation.
func (g *Gateway) postPhoneAlert(ctx context.Context, d *phoneDevice, expires int64, payload map[string]any) {
	g.phoneMu.Lock()
	current := g.phone
	g.phoneMu.Unlock()
	if current != nil && current.Code == d.Code && current.Token == d.Token {
		pushResult(ctx, g.apns.post(ctx, d.Token, expires, "alert", payload))
	}
}

func pushResult(ctx context.Context, err error) {
	if err != nil && ctx.Err() == nil {
		slog.Warn("iPhone notification failed", "error", err)
	}
}

// Reserve one session before contacting APNs. A delayed update token from a
// previous session must never take over the current activity.
func (g *Gateway) syncActivity(ctx context.Context, d *phoneDevice, count int, urgent bool, now int64, level string, expires int64) error {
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
		body := approvalAlert
		if count > 1 {
			body = fmt.Sprintf("%d approvals waiting in your inbox.", count)
		}
		aps["alert"] = map[string]string{"title": "Gateway", "body": body}
		aps["interruption-level"] = level
	default:
		aps["event"] = "update"
	}
	if next.ActivityID != d.ActivityID {
		g.phoneMu.Lock()
		if g.phone != d {
			g.phoneMu.Unlock()
			return fmt.Errorf("phone registration changed before activity delivery")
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
	return g.apns.post(ctx, token, expires, "liveactivity", map[string]any{"aps": aps})
}

package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"ampcode.com/lox/amp-mcp-gateway/internal/store"
)

type phoneDevice struct {
	Code       string
	Read, Sign []byte
	phoneDelivery
}

type phoneDelivery struct {
	Token                               string
	Alerts                              bool
	Grouped                             bool
	TimeSensitive                       string `json:"interruptionMode,omitempty"`
	StartToken, ActivityID, UpdateToken string
	Started                             int64
}

type phonePair struct {
	Token   string
	Expires time.Time
	Device  *phoneDevice
}

func (g *Gateway) initPhone() error {
	b, err := g.store.LoadPhone(context.Background())
	if err != nil {
		return err
	}
	if b != nil {
		if err := json.Unmarshal(b, &g.phone); err != nil {
			return err
		}
	}
	g.challenges = make(map[string]time.Time)
	if !g.cfg.Demo {
		g.apns = deploymentAPNS()
	}
	return nil
}

// Caller holds phoneMu through persistence so revocation and decisions serialize.
func (g *Gateway) savePhone(ctx context.Context, device *phoneDevice, actor string) error {
	var b []byte
	if device != nil {
		b, _ = json.Marshal(device)
	}
	if err := g.store.SavePhone(ctx, b, actor); err != nil {
		return err
	}
	if actor != "" {
		clear(g.challenges)
	}
	g.phone = device
	g.signalPush()
	return nil
}

type phoneRequest struct {
	Action, Code, Nonce, ID, Digest, Token string
	Read, Sign, Signature                  []byte
}

// ServePhone never accepts browser or agent credentials. The owner header
// only routes the request; the device signs the owner and origin too.
func (g *Gateway) ServePhone(w http.ResponseWriter, r *http.Request) {
	var q phoneRequest
	if r.Header.Get("X-Gateway-Owner") != g.cfg.AmpUserID || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q) != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	g.phoneMu.Lock()
	result, status := g.phoneAction(r.Context(), q)
	g.phoneMu.Unlock()
	if result == nil {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (g *Gateway) phoneAction(ctx context.Context, q phoneRequest) (any, int) {
	now := time.Now()
	if q.Action == "pair" {
		p := g.pairing
		if g.phone != nil || p == nil || p.Device != nil || !now.Before(p.Expires) || q.Token != p.Token || bytes.Equal(q.Read, q.Sign) {
			return nil, 401
		}
		for _, key := range [][]byte{q.Read, q.Sign} {
			if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key); err != nil {
				return nil, 400
			}
		}
		sum := sha256.Sum256(append(q.Read, q.Sign...))
		p.Device = &phoneDevice{Code: hex.EncodeToString(sum[:6]), Read: q.Read, Sign: q.Sign}
		return nil, 204
	}
	device := g.phone
	if device == nil || q.Code != device.Code {
		return nil, 401
	}
	if q.Action == "challenge" {
		maps.DeleteFunc(g.challenges, func(_ string, expiry time.Time) bool { return !now.Before(expiry) })
		if len(g.challenges) >= 32 {
			return nil, 429
		}
		nonce := rand.Text()
		g.challenges[nonce] = now.Add(time.Minute)
		return map[string]string{"nonce": nonce}, 200
	}
	expiry := g.challenges[q.Nonce]
	delete(g.challenges, q.Nonce)
	if !now.Before(expiry) || !device.verify(q, g.cfg.BaseURL, g.cfg.AmpUserID) {
		return nil, 401
	}
	switch q.Action {
	case "register", "alerts", "grouped", "activity":
		if g.apns == nil {
			return nil, 503
		}
		if !apnsDeviceToken.MatchString(q.Token) {
			return nil, 400
		}
		updated := *device
		switch q.Action {
		case "activity":
			if q.ID == "" || q.ID != device.ActivityID {
				return nil, 409
			}
			updated.UpdateToken = q.Token
		case "alerts", "grouped":
			// The signed ID and digest carry the alert preference and push-to-start token.
			if (q.ID != "never" && q.ID != "requested" && q.ID != "always") || (q.Digest != "" && !apnsDeviceToken.MatchString(q.Digest)) {
				return nil, 400
			}
			updated.Alerts, updated.Token, updated.StartToken = true, q.Token, q.Digest
			updated.Grouped = q.Action == "grouped"
			updated.TimeSensitive = q.ID
		case "register":
			updated.phoneDelivery = phoneDelivery{Token: q.Token}
		}
		if updated.phoneDelivery != device.phoneDelivery {
			if err := g.savePhone(ctx, &updated, ""); err != nil {
				return nil, 503
			}
		}
		return nil, 204
	case "notification":
		id, err := g.store.ResolvePhoneReference(device.Code, q.ID)
		if err != nil {
			return nil, 404
		}
		o, err := g.store.Get(ctx, id)
		if err != nil {
			return nil, 404
		}
		return newPhoneReceipt(o), 200
	case "inbox":
		list, err := g.phoneInbox(ctx, time.Now().Unix())
		if err != nil {
			return nil, 503
		}
		items := make([]phoneReceipt, 0, len(list))
		for _, o := range list {
			items = append(items, phoneReceipt{
				ID: o.ID, Tool: o.Tool, Account: o.Account, Connection: o.Connection,
				Thread: o.AmpThreadID, Project: o.AmpProjectID, Shared: o.Influenced,
				Status: o.Status, Created: o.Created, Urgent: o.Urgent, AlertGroup: device.alertGroup(o),
			})
		}
		return items, 200
	case "receipt", "approve", "deny":
		o, err := g.store.Get(ctx, q.ID)
		if err != nil {
			return nil, 404
		}
		receipt := newPhoneReceipt(o)
		if q.Action != "receipt" {
			if q.Digest != receipt.Digest {
				return nil, 409
			}
			approve := q.Action == "approve"
			err = g.decide(ctx, q.ID, "iphone:"+device.Code, approve, "once", "")
			if errors.Is(err, store.ErrNotPending) {
				return nil, 409
			}
			if err != nil {
				return nil, 503
			}
			receipt.Status = store.OperationDenied
			if approve {
				receipt.Status = store.OperationReady
			}
		}
		return receipt, 200
	default:
		return nil, 400
	}
}

func (d *phoneDevice) verify(q phoneRequest, origin, owner string) bool {
	raw := d.Read
	if q.Action == "approve" || q.Action == "deny" {
		raw = d.Sign
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return false
	}
	fields := []string{"gateway-phone-v1", strings.TrimRight(origin, "/"), owner, d.Code, q.Nonce, q.Action, q.ID, q.Digest, q.Token}
	for _, field := range fields {
		if strings.ContainsAny(field, "\r\n") {
			return false
		}
	}
	hash := sha256.Sum256([]byte(strings.Join(fields, "\n")))
	return ecdsa.VerifyASN1(key, hash[:], q.Signature)
}

// Keep exact JSON number spellings on iOS and never send execution results,
// which can include private data or a credential redemption URL.
type phoneReceipt struct {
	AlertGroup    string `json:"alertGroup,omitempty"`
	Urgent        bool   `json:"urgent,omitempty"`
	UrgencyReason string `json:"urgencyReason,omitempty"`
	ID            string `json:"id"`
	Tool          string `json:"tool"`
	Account       string `json:"account"`
	Connection    string `json:"connection"`
	Thread        string `json:"thread"`
	Project       string `json:"project"`
	Shared        bool   `json:"shared"`
	Status        string `json:"status"`
	Created       int64  `json:"created"`
	Expires       int64  `json:"expires"`
	Arguments     string `json:"arguments"`
	Digest        string `json:"digest"`
}

func (g *Gateway) phoneInbox(ctx context.Context, now int64) ([]store.OperationSummary, error) {
	list, err := g.store.ListStatus(ctx, store.OperationPending)
	return slices.DeleteFunc(list, func(o store.OperationSummary) bool { return o.Expires <= now }), err
}

func newPhoneReceipt(o store.Operation) phoneReceipt {
	args, _ := json.Marshal(o.Arguments)
	r := phoneReceipt{ID: o.ID, Tool: o.Tool, Account: o.Account, Connection: o.Connection, Thread: o.AmpThreadID, Project: o.AmpProjectID, Shared: o.AmpThreadMultiplayer || o.AmpThreadNonOwnerCanInfluence, Status: o.Status, Created: o.Created, Expires: o.Expires, Arguments: prettyJSON(args)}
	r.Urgent, r.UrgencyReason = o.UrgencyReason != "", o.UrgencyReason
	r.Digest = digest([]any{r, o.Digest, o.ConnectionBinding})
	return r
}

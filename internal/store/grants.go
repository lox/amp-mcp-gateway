package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// ApprovalGrant is durable authority for future calls in one Amp identity scope.
// Its target and identity details are encrypted in the ledger.
type ApprovalGrant struct {
	ID             string `json:"id"`
	Scope          string `json:"scope"`
	Breadth        string `json:"breadth,omitempty"`
	Expiry         string `json:"expiry,omitempty"`
	Tool           string `json:"tool"`
	Connection     string `json:"connection"`
	Binding        string `json:"binding"`
	Arguments      string `json:"arguments,omitempty"`
	AmpUserID      string `json:"amp_user_id"`
	AmpWorkspaceID string `json:"amp_workspace_id,omitempty"`
	AmpProjectID   string `json:"amp_project_id,omitempty"`
	AmpThreadID    string `json:"amp_thread_id,omitempty"`
	OperationID    string `json:"operation_id"`
	Created        int64  `json:"created"`
}

// Expires returns zero for indefinite consent.
func (g ApprovalGrant) Expires() time.Time {
	if g.Expiry == "never" {
		return time.Time{}
	}
	if g.Expiry == "24h" {
		return time.Unix(g.Created, 0).Add(24 * time.Hour)
	}
	return time.Unix(g.Created, 0).Add(time.Hour)
}

// ApprovalOptions describes reusable consent. All fields are required.
type ApprovalOptions struct {
	Breadth string
	Scope   string
	Expiry  string
}

func argumentsDigest(arguments map[string]any) string {
	raw, _ := json.Marshal(arguments)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func approvalGrant(o Operation, options ApprovalOptions) (ApprovalGrant, error) {
	g := ApprovalGrant{
		Scope: options.Scope, Breadth: options.Breadth, Expiry: options.Expiry,
		Tool: o.Tool, Connection: o.Connection, Binding: o.Binding,
		AmpUserID: o.AmpUserID, AmpWorkspaceID: o.AmpWorkspaceID, AmpProjectID: o.AmpProjectID,
		OperationID: o.ID,
	}
	switch options.Breadth {
	case "exact":
		g.Arguments = argumentsDigest(o.Arguments)
	case "tool":
	case "connection":
		if o.ConnectionBinding == "" {
			return g, errors.New("connection approval requires connection binding")
		}
		g.Tool, g.Binding = "", o.ConnectionBinding
	default:
		return g, errors.New("invalid approval breadth")
	}
	if options.Expiry != "1h" && options.Expiry != "24h" && options.Expiry != "never" {
		return g, errors.New("invalid approval expiry")
	}
	switch options.Scope {
	case "thread":
		if o.AmpUserID == "" || o.AmpThreadID == "" {
			return g, errors.New("thread approval requires verified Amp user and thread identity")
		}
		g.AmpThreadID = o.AmpThreadID
	case "project":
		if o.AmpUserID == "" || o.AmpProjectID == "" {
			return g, errors.New("project approval requires verified Amp user and project identity")
		}
	default:
		return g, errors.New("invalid approval scope")
	}
	g.ID = grantID(g)
	return g, nil
}

func grantID(g ApprovalGrant) string {
	raw, _ := json.Marshal([]any{"approval-grant-v2", g.Scope, g.Breadth, g.Tool, g.Connection, g.Binding, g.Arguments, g.AmpUserID, g.AmpWorkspaceID, g.AmpProjectID, g.AmpThreadID})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func approvalGrantIDs(o Operation) []string {
	ids := []string{}
	for _, scope := range []string{"thread", "project"} {
		for _, breadth := range []string{"exact", "tool", "connection"} {
			if g, err := approvalGrant(o, ApprovalOptions{Breadth: breadth, Scope: scope, Expiry: "1h"}); err == nil {
				// Expiry is deliberately not part of grant identity, allowing renewal.
				ids = append(ids, g.ID)
			}
		}
	}
	return ids
}

func (s *Store) activeGrant(ctx context.Context, tx *sql.Tx, id string) (*ApprovalGrant, error) {
	g, err := s.decodeGrant(tx.QueryRowContext(ctx, "SELECT id,payload FROM approval_grants WHERE id=? AND active=1", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if expiry := g.Expires(); !expiry.IsZero() && !time.Now().Before(expiry) {
		return nil, nil
	}
	return &g, nil
}

func (s *Store) saveGrant(ctx context.Context, tx *sql.Tx, o Operation, options ApprovalOptions) (ApprovalGrant, error) {
	g, err := approvalGrant(o, options)
	if err != nil {
		return g, err
	}
	g.Created = time.Now().Unix()
	raw, err := json.Marshal(g)
	if err != nil {
		return g, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO approval_grants(id,active,created,payload) VALUES(?,1,?,?)
ON CONFLICT(id) DO UPDATE SET active=1,created=excluded.created,payload=excluded.payload`, g.ID, g.Created, s.seal("approval-grant:"+g.ID, raw))
	return g, err
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// coveredPending returns the other unexpired pending requests that grant g
// would have allowed at submission. Grant identity already binds owner, Amp
// scope, connection, tool and the catalogue binding recorded at submission;
// current must also confirm each request still matches the live catalogue and
// configuration, so a changed or blocked tool stays pending.
func (s *Store) coveredPending(ctx context.Context, q querier, g ApprovalGrant, current func(Operation) bool) ([]Operation, error) {
	if current == nil {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, "SELECT id,status,payload FROM operations WHERE status='pending' AND expires>? AND id<>? ORDER BY created,id", time.Now().Unix(), g.OperationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var covered []Operation
	for rows.Next() {
		o, err := s.decode(rows)
		if err != nil {
			return nil, err
		}
		if slices.Contains(approvalGrantIDs(o), g.ID) && current(o) {
			covered = append(covered, o)
		}
	}
	return covered, rows.Err()
}

// coverageDigest identifies exactly which requests a new grant would also approve.
func coverageDigest(covered []Operation) string {
	ids := make([]string, len(covered))
	for i, o := range covered {
		ids[i] = o.ID
	}
	slices.Sort(ids)
	raw, _ := json.Marshal(ids)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// PendingCoveredBy counts the other pending requests that approving id with
// options would also approve, and returns the digest ApproveWithOptions
// requires to approve exactly those. A nil current covers none.
func (s *Store) PendingCoveredBy(ctx context.Context, id string, options ApprovalOptions, current func(Operation) bool) (int, string, error) {
	o, err := s.Get(ctx, id)
	if err != nil {
		return 0, "", err
	}
	g, err := approvalGrant(o, options)
	if err != nil {
		return 0, "", err
	}
	covered, err := s.coveredPending(ctx, s.db, g, current)
	return len(covered), coverageDigest(covered), err
}

// Approve authorizes a pending operation once and optionally grants its exact
// tool and binding to the verified Amp thread or project in the same transaction.
// It approves no other pending requests.
func (s *Store) Approve(ctx context.Context, id, actor, scope string) error {
	if scope == "once" {
		return s.Decide(ctx, id, actor, true)
	}
	_, err := s.decide(ctx, id, actor, true, &ApprovalOptions{Breadth: "tool", Scope: scope, Expiry: "1h"}, nil, "")
	return err
}

// ApproveWithOptions atomically approves an operation, stores reusable consent
// and approves the other pending requests that consent covers and current
// confirms. It returns how many other requests it approved; a nil current
// approves none. Each is attributed to the new consent, so revoking it before
// a claim denies them like requests the grant allowed at submission. shown is
// the PendingCoveredBy digest the reviewer saw; when the covered set differs,
// nothing changes and it returns ErrCoverageChanged. A nil current ignores shown.
func (s *Store) ApproveWithOptions(ctx context.Context, id, actor string, options ApprovalOptions, current func(Operation) bool, shown string) (int, error) {
	return s.decide(ctx, id, actor, true, &options, current, shown)
}

func (s *Store) decodeGrant(row scanner) (ApprovalGrant, error) {
	var g ApprovalGrant
	var id string
	var payload []byte
	if err := row.Scan(&id, &payload); err != nil {
		return g, err
	}
	raw, err := s.open("approval-grant:"+id, payload)
	if err != nil {
		return g, err
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return g, err
	}
	if g.ID != id || grantID(g) != id {
		return g, errors.New("approval grant identity mismatch")
	}
	return g, nil
}

// ApprovalGrants returns unexpired active standing approvals, newest first.
func (s *Store) ApprovalGrants(ctx context.Context) ([]ApprovalGrant, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,payload FROM approval_grants WHERE active=1 ORDER BY created DESC,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	grants := []ApprovalGrant{}
	for rows.Next() {
		g, err := s.decodeGrant(rows)
		if err != nil {
			return nil, err
		}
		if expiry := g.Expires(); expiry.IsZero() || time.Now().Before(expiry) {
			grants = append(grants, g)
		}
	}
	return grants, rows.Err()
}

// RevokeApprovalGrant prevents future submissions and claims using this consent.
// It cannot cancel operations already claimed or directly approved by the owner.
func (s *Store) RevokeApprovalGrant(ctx context.Context, id, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	g, err := s.decodeGrant(tx.QueryRowContext(ctx, "SELECT id,payload FROM approval_grants WHERE id=? AND active=1", id))
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("approval grant unavailable or already revoked")
	}
	if err != nil {
		return err
	}
	r, err := tx.ExecContext(ctx, "UPDATE approval_grants SET active=0 WHERE id=? AND active=1", id)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("approval grant unavailable or already revoked")
	}
	if err := event(ctx, tx, g.OperationID, "approval-revoked", actor); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) revokeConnectionGrants(ctx context.Context, tx *sql.Tx, connection string) error {
	rows, err := tx.QueryContext(ctx, "SELECT id,payload FROM approval_grants WHERE active=1")
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		g, err := s.decodeGrant(rows)
		if err != nil {
			rows.Close()
			return err
		}
		if g.Connection == connection {
			ids = append(ids, g.ID)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, "UPDATE approval_grants SET active=0 WHERE id=?", id); err != nil {
			return err
		}
	}
	return nil
}

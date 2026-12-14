// Package store persists encrypted credentials and the single-owner operation ledger.
package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

// Store is a single-process SQLite ledger. Payloads and credentials are encrypted.
type Store struct {
	db      *sql.DB
	aead    cipher.AEAD
	lock    *os.File
	limits  ledgerUsage
	ready   chan struct{}
	pending chan string
}

// Operation is an immutable request with mutable execution state.
type Operation struct {
	UrgencyReason                 string          `json:"urgency_reason,omitempty"`
	ID                            string          `json:"id"`
	Tool                          string          `json:"tool"`
	Connection                    string          `json:"connection"`
	Account                       string          `json:"account"`
	AmpSubject                    string          `json:"amp_subject,omitempty"`
	AmpUserID                     string          `json:"amp_user_id,omitempty"`
	AmpWorkspaceID                string          `json:"amp_workspace_id,omitempty"`
	AmpProjectID                  string          `json:"amp_project_id,omitempty"`
	AmpThreadID                   string          `json:"amp_thread_id,omitempty"`
	AmpThreadVisibility           string          `json:"amp_thread_visibility,omitempty"`
	AmpThreadMultiplayer          bool            `json:"amp_thread_multiplayer,omitempty"`
	AmpThreadNonOwnerCanInfluence bool            `json:"amp_thread_non_owner_can_influence,omitempty"`
	AmpThreadContext              bool            `json:"amp_thread_context,omitempty"`
	Model                         string          `json:"model_reported,omitempty"`
	Arguments                     map[string]any  `json:"arguments"`
	Digest                        string          `json:"digest"`
	Binding                       string          `json:"binding"`
	ConnectionBinding             string          `json:"connection_binding,omitempty"`
	ApprovalScope                 string          `json:"approval_scope,omitempty"`
	ApprovalGrant                 string          `json:"approval_grant,omitempty"`
	ApprovalGrantSource           string          `json:"approval_grant_source,omitempty"`
	Private                       bool            `json:"private,omitempty"`
	Status                        string          `json:"status"`
	Created                       int64           `json:"created"`
	Expires                       int64           `json:"expires"`
	Result                        json.RawMessage `json:"result,omitempty"`
}

const schemaVersion = 1

// Event records a durable state transition without tool payloads or credentials.
type Event struct {
	Sequence               int64
	Operation, Kind, Actor string
	Time                   int64
}

// lockDatabase holds path's lock file for the life of the process, so a
// second gateway cannot open the same database.
func lockDatabase(path string) (*os.File, error) {
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("database already in use by another gateway")
	}
	return lock, nil
}

// Open opens the database, excludes other gateway processes, and recovers ambiguous dispatches.
func Open(path, key string) (*Store, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	lock, err := lockDatabase(path)
	if err != nil {
		return nil, err
	}
	info, statErr := os.Stat(path)
	fresh := errors.Is(statErr, os.ErrNotExist) || statErr == nil && info.Size() == 0
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		lock.Close()
		return nil, statErr
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		lock.Close()
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		lock.Close()
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, aead: aead, lock: lock, ready: make(chan struct{}, 1), pending: make(chan string, 16), limits: ledgerUsage{operations: 10000, events: 50000, bytes: 64 << 20, outstanding: 16}}
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		s.Close()
		return nil, err
	}
	if !fresh && version == 0 {
		s.Close()
		return nil, errors.New("legacy schema version 0 requires explicit offline migration before opening")
	}
	if version != 0 && version != schemaVersion {
		s.Close()
		return nil, fmt.Errorf("unsupported database schema version %d (expected %d)", version, schemaVersion)
	}
	_, err = db.Exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
	BEGIN;
CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS approval_phone (id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS catalogue (id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS secrets (id TEXT PRIMARY KEY, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS operations (id TEXT PRIMARY KEY, status TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS operation_watches (operation TEXT PRIMARY KEY, payload BLOB NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next INTEGER NOT NULL DEFAULT 0);
CREATE TRIGGER IF NOT EXISTS operations_delete_watch AFTER DELETE ON operations BEGIN DELETE FROM operation_watches WHERE operation=OLD.id; END;
CREATE TABLE IF NOT EXISTS http_attempts (operation TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 10), request BLOB NOT NULL, response BLOB, PRIMARY KEY(operation,sequence));
CREATE TRIGGER IF NOT EXISTS operations_delete_http_attempts AFTER DELETE ON operations BEGIN DELETE FROM http_attempts WHERE operation=OLD.id; END;
CREATE TABLE IF NOT EXISTS operation_summaries (id TEXT PRIMARY KEY, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS approval_grants (id TEXT PRIMARY KEY, active INTEGER NOT NULL, created INTEGER NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS credential_leases (id TEXT PRIMARY KEY, expires INTEGER NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, operation TEXT NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL, time INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS operations_history ON operations(created DESC,id DESC);
CREATE INDEX IF NOT EXISTS events_operation ON events(operation,sequence);
PRAGMA user_version=1;
COMMIT;`)
	if err != nil {
		s.Close()
		return nil, err
	}
	// Reject a wrong key before recovery mutates an existing ledger.
	var id string
	var payload []byte
	err = db.QueryRow(`SELECT 'token:'||id,payload FROM tokens UNION ALL SELECT 'secret:'||id,payload FROM secrets UNION ALL SELECT 'operation:'||id,payload FROM operations UNION ALL SELECT 'approval-grant:'||id,payload FROM approval_grants UNION ALL SELECT 'credential-lease:'||id,payload FROM credential_leases UNION ALL SELECT 'catalogue',payload FROM catalogue LIMIT 1`).Scan(&id, &payload)
	if err == nil {
		_, err = s.open(id, payload)
		if err != nil {
			// Journaled operations deliberately use AAD unknown to old binaries.
			_, err = s.open("http-journal:"+id, payload)
		}
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.Close()
		return nil, errors.New("cannot decrypt existing ledger: check encryption key and database integrity")
	}
	// browser_pairings held reconnect credentials for the removed native Chrome integration.
	_, err = db.Exec(`BEGIN; DROP TABLE IF EXISTS browser_pairings; INSERT INTO events(operation,kind,actor,time) SELECT id,'unknown','restart',unixepoch() FROM operations WHERE status='running'; UPDATE operations SET status='unknown' WHERE status='running'; COMMIT;`)
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func newAEAD(key string) (cipher.AEAD, error) {
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) != 32 {
		return nil, errors.New("encryption key must be base64-encoded 32 bytes")
	}
	block, err := aes.NewCipher(b)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Close releases the database and process lock.
func (s *Store) Close() error { return errors.Join(s.db.Close(), s.lock.Close()) }

func (s *Store) seal(id string, b []byte) []byte {
	return s.aead.Seal(nil, nil, b, []byte(id))
}
func (s *Store) open(id string, b []byte) ([]byte, error) {
	return s.aead.Open(nil, nil, b, []byte(id))
}

// credentialKey is where an OAuth grant lives in the tokens table: the
// connection ID and the 64-hex digest of the configuration it was granted
// under. Removing a connection deletes every key of this shape for it.
func credentialKey(connection, binding string) (string, error) {
	if connection == "" || strings.Contains(connection, ":") || len(binding) != 64 || strings.Trim(binding, "0123456789abcdef") != "" {
		return "", errors.New("invalid credential key")
	}
	return connection + ":" + binding, nil
}

// LoadCredential returns connection's OAuth grant under binding, or nil.
func (s *Store) LoadCredential(ctx context.Context, connection, binding string) ([]byte, error) {
	key, err := credentialKey(connection, binding)
	if err != nil {
		return nil, err
	}
	return s.LoadToken(ctx, key)
}

// SaveCredential persists a refreshed OAuth grant before it is used.
func (s *Store) SaveCredential(ctx context.Context, connection, binding string, raw []byte) error {
	key, err := credentialKey(connection, binding)
	if err != nil {
		return err
	}
	return s.SaveToken(ctx, key, raw)
}

// LoadToken returns the record stored under id, or nil. See keys.go.
func (s *Store) LoadToken(ctx context.Context, id string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT payload FROM tokens WHERE id=?", id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.open("token:"+id, b)
}

// SaveToken stores b under id. See keys.go.
// An explicit transaction ensures cancellation either rolls back before commit
// or lets Commit finish without reporting a committed write as cancelled.
func (s *Store) SaveToken(ctx context.Context, id string, b []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO tokens VALUES (?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", id, s.seal("token:"+id, b)); err != nil {
		return err
	}
	return tx.Commit()
}

// LoadCatalogue retrieves the encrypted browser-managed configuration, including credentials.
func (s *Store) LoadCatalogue(ctx context.Context) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT payload FROM catalogue WHERE id=1").Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.open("catalogue", b)
}

// LoadSecrets retrieves browser-managed secret integrations from storage that
// older gateway binaries cannot overwrite.
func (s *Store) LoadSecrets(ctx context.Context) (map[string][]byte, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,payload FROM secrets ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	secrets := map[string][]byte{}
	for rows.Next() {
		var id string
		var encrypted []byte
		if err := rows.Scan(&id, &encrypted); err != nil {
			return nil, err
		}
		payload, err := s.open("secret:"+id, encrypted)
		if err != nil {
			return nil, err
		}
		secrets[id] = payload
	}
	return secrets, rows.Err()
}

// SaveCatalogue commits configuration and revokes queued approvals atomically.
// Running operations must finish before their authority can change.
func (s *Store) SaveCatalogue(ctx context.Context, b []byte, events ...Event) error {
	return s.saveCatalogue(ctx, b, nil, nil, nil, events...)
}

// SaveCatalogueProtectingWithSecrets atomically replaces the current secret
// integrations and marks existing results from private connections private.
// Legacy catalogue saves preserve this separate storage.
func (s *Store) SaveCatalogueProtectingWithSecrets(ctx context.Context, b []byte, privateConnections map[string]bool, secrets map[string][]byte, events ...Event) error {
	return s.saveCatalogue(ctx, b, privateConnections, secrets, nil, events...)
}

// connectionScope confines a catalogue change's revocation to one connection.
type connectionScope struct {
	id, reason string
	forget     bool
}

// SaveConnectionCatalogue commits a change to one remote connection, such as
// disabling or removing it. It denies only that connection's queued requests,
// recording reason as the audit actor, and revokes only its standing approvals.
// Other connections keep their authority because their tool bindings do not
// cover this connection. With forget, it also deletes every stored OAuth
// credential for the connection. Running operations must finish first.
func (s *Store) SaveConnectionCatalogue(ctx context.Context, b []byte, connection, reason string, forget bool, events ...Event) error {
	return s.saveCatalogue(ctx, b, nil, nil, &connectionScope{id: connection, reason: reason, forget: forget}, events...)
}

// RetireConnection denies one connection's queued requests and revokes its
// standing approvals, recording reason as the audit actor, without changing
// the catalogue. Use it for a connection that this release no longer provides.
func (s *Store) RetireConnection(ctx context.Context, connection, reason string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.revokeConnection(ctx, tx, connectionScope{id: connection, reason: reason}); err != nil {
		return err
	}
	return tx.Commit()
}

// MigrateCatalogueSecrets moves already-authorized secret records out of a
// pre-release catalogue shape without changing operation or grant authority.
func (s *Store) MigrateCatalogueSecrets(ctx context.Context, b []byte, secrets map[string][]byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO catalogue VALUES (1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", s.seal("catalogue", b)); err != nil {
		return err
	}
	if err := s.replaceSecrets(ctx, tx, secrets); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) replaceSecrets(ctx context.Context, tx *sql.Tx, secrets map[string][]byte) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM secrets"); err != nil {
		return err
	}
	for id, payload := range secrets {
		if _, err := tx.ExecContext(ctx, "INSERT INTO secrets VALUES (?,?)", id, s.seal("secret:"+id, payload)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) saveCatalogue(ctx context.Context, b []byte, privateConnections map[string]bool, secrets map[string][]byte, scope *connectionScope, events ...Event) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var running int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM operations WHERE status='running'").Scan(&running); err != nil {
		return err
	}
	if running != 0 {
		return errors.New("wait for running operations before changing connections or policies")
	}
	if len(privateConnections) > 0 {
		rows, err := tx.QueryContext(ctx, "SELECT id,status,payload FROM operations")
		if err != nil {
			return err
		}
		var protected []Operation
		for rows.Next() {
			o, err := s.decode(rows)
			if err != nil {
				rows.Close()
				return err
			}
			if privateConnections[o.Connection] && !o.Private {
				o.Private = true
				protected = append(protected, o)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, o := range protected {
			payload, err := json.Marshal(o)
			if err != nil {
				return err
			}
			encrypted, err := s.sealOperation(ctx, tx, o.ID, payload)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE operations SET payload=? WHERE id=?", encrypted, o.ID); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO catalogue VALUES (1,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", s.seal("catalogue", b)); err != nil {
		return err
	}
	if secrets != nil {
		if err := s.replaceSecrets(ctx, tx, secrets); err != nil {
			return err
		}
	}
	if scope != nil {
		if err := s.revokeConnection(ctx, tx, *scope); err != nil {
			return err
		}
	} else {
		if err := denyQueued(ctx, tx, "catalogue-changed"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE approval_grants SET active=0 WHERE active=1"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM credential_leases"); err != nil {
			return err
		}
	}
	for _, e := range events {
		if _, err := tx.ExecContext(ctx, "INSERT INTO events(operation,kind,actor,time) VALUES(?,?,?,unixepoch())", e.Operation, e.Kind, e.Actor); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// revokeConnection denies one connection's queued requests and revokes its
// standing approvals. Remote connections never hold credential leases.
func (s *Store) revokeConnection(ctx context.Context, tx *sql.Tx, scope connectionScope) error {
	rows, err := tx.QueryContext(ctx, "SELECT id,status,payload FROM operations WHERE status IN ('pending','ready')")
	if err != nil {
		return err
	}
	var queued []string
	for rows.Next() {
		o, err := s.decode(rows)
		if err != nil {
			rows.Close()
			return err
		}
		if o.Connection == scope.id {
			queued = append(queued, o.ID)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range queued {
		if _, err := tx.ExecContext(ctx, "UPDATE operations SET status='denied' WHERE id=?", id); err != nil {
			return err
		}
		if err := event(ctx, tx, id, "denied", scope.reason); err != nil {
			return err
		}
	}
	if err := s.revokeConnectionGrants(ctx, tx, scope.id); err != nil {
		return err
	}
	if scope.forget {
		// Delete every credentialKey for this connection, including grants
		// under earlier configurations. Match only that shape so other records
		// in this table can never be deleted by a connection name.
		prefix := scope.id + ":"
		if _, err := tx.ExecContext(ctx, "DELETE FROM tokens WHERE length(id)=? AND substr(id,1,?)=?", len(prefix)+64, len(prefix), prefix); err != nil {
			return err
		}
	}
	return nil
}

// denyQueued denies every pending and ready operation, recording reason as the
// actor, because the authority they were submitted under changed.
func denyQueued(ctx context.Context, tx *sql.Tx, reason string) error {
	if _, err := tx.ExecContext(ctx, "INSERT INTO events(operation,kind,actor,time) SELECT id,'denied',?,unixepoch() FROM operations WHERE status IN ('pending','ready')", reason); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE operations SET status='denied' WHERE status IN ('pending','ready')")
	return err
}

// RecordEvent records a payload-free review lifecycle event.
func (s *Store) RecordEvent(ctx context.Context, e Event) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO events(operation,kind,actor,time) VALUES(?,?,?,unixepoch())", e.Operation, e.Kind, e.Actor)
	return err
}

// Reauthorize saves an OAuth grant a person just made and invalidates queued
// requests and the connection's standing approvals. A running request must
// finish first so it cannot switch accounts mid-dispatch.
func (s *Store) Reauthorize(ctx context.Context, connection, binding string, b []byte) error {
	id, err := credentialKey(connection, binding)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var running int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM operations WHERE status='running'").Scan(&running); err != nil {
		return err
	}
	if running != 0 {
		return errors.New("wait for running operations before reconnecting")
	}
	if err := denyQueued(ctx, tx, "connection-reauthorized"); err != nil {
		return err
	}
	if err := s.revokeConnectionGrants(ctx, tx, connection); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO tokens VALUES (?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", id, s.seal("token:"+id, b)); err != nil {
		return err
	}
	return tx.Commit()
}

type scanner interface{ Scan(...any) error }

func (s *Store) decode(row scanner) (Operation, error) {
	var o Operation
	var id, status string
	var b []byte
	if err := row.Scan(&id, &status, &b); err != nil {
		return o, err
	}
	raw, err := s.open("operation:"+id, b)
	if err != nil {
		raw, err = s.open("http-journal:operation:"+id, b)
	}
	if err != nil {
		return o, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	err = decoder.Decode(&o)
	o.Status = status
	return o, err
}

// Get retrieves a stored operation.
func (s *Store) Get(ctx context.Context, id string) (Operation, error) {
	return s.decode(s.db.QueryRowContext(ctx, "SELECT id,status,payload FROM operations WHERE id=?", id))
}

// Submit persists intent and audit atomically. Reusing an ID for another request is rejected.
// An active standing grant may authorize a request that would otherwise remain pending.
func (s *Store) Submit(ctx context.Context, o Operation) (Operation, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return o, err
	}
	defer tx.Rollback()
	existing, err := s.decode(tx.QueryRowContext(ctx, "SELECT id,status,payload FROM operations WHERE id=?", o.ID))
	if err == nil {
		if existing.Digest != o.Digest {
			return o, errors.New("request ID already used for different arguments or authority")
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return o, err
	}
	if o.Status == OperationPending {
		for _, id := range approvalGrantIDs(o) {
			grant, err := s.activeGrant(ctx, tx, id)
			if err != nil {
				return o, err
			}
			if grant != nil {
				o.ApprovalScope, o.ApprovalGrant = grant.Scope, grant.ID
				o.ApprovalGrantSource = grant.OperationID
				o.Status = OperationReady
				break
			}
		}
	}
	b, err := json.Marshal(o)
	if err != nil {
		return o, err
	}
	actor := o.AmpSubject
	if o.AmpUserID != "" {
		actor = "amp:" + o.AmpUserID
	}
	encrypted := s.seal("operation:"+o.ID, b)
	delta := ledgerUsage{operations: 1, events: 1, bytes: int64(len(encrypted) + len(o.ID) + len(o.Status) + len(actor))}
	if o.Status == OperationPending || o.Status == OperationReady || o.Status == OperationRunning {
		delta.outstanding = 1
	}
	if err := s.checkAdmission(ctx, tx, delta); err != nil {
		return o, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO operations VALUES (?,?,?,?,?)", o.ID, o.Status, o.Created, o.Expires, encrypted); err != nil {
		return o, err
	}
	if err = event(ctx, tx, o.ID, o.Status, actor); err != nil {
		return o, err
	}
	if err := s.saveSummary(ctx, tx, summary(o)); err != nil {
		return o, err
	}
	if err := tx.Commit(); err != nil {
		return o, err
	}
	if o.Status == OperationReady {
		s.signalReady()
	} else if o.Status == OperationPending {
		select {
		case s.pending <- o.ID:
		default:
		}
	}
	return o, nil
}

// Pending reports new commits only. Push delivery is best effort; the inbox
// reads the ledger regardless of notification delivery.
func (s *Store) Pending() <-chan string { return s.pending }

// Ready coalesces post-commit wakeups for the single account worker. The worker
// must drain ready operations at startup and after every wakeup.
func (s *Store) Ready() <-chan struct{} { return s.ready }

func (s *Store) signalReady() {
	select {
	case s.ready <- struct{}{}:
	default:
	}
}

func event(ctx context.Context, tx *sql.Tx, id, kind, actor string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO events(operation,kind,actor,time) VALUES (?,?,?,?)", id, kind, actor, time.Now().Unix())
	return err
}

// Operation statuses, which are also the kinds of the events that record
// them. Pending awaits the owner, ready awaits the worker; the last four
// statuses end an operation.
const (
	OperationPending   = "pending"
	OperationReady     = "ready"
	OperationRunning   = "running"
	OperationSucceeded = "succeeded"
	OperationFailed    = "failed"
	OperationUnknown   = "unknown"
	OperationDenied    = "denied"
	OperationExpired   = "expired"
)

// OperationStatuses lists every operation status in lifecycle order.
var OperationStatuses = []string{OperationPending, OperationReady, OperationRunning, OperationSucceeded, OperationFailed, OperationUnknown, OperationDenied, OperationExpired}

// ErrNotPending reports a decision on a request that was already decided or expired.
var ErrNotPending = errors.New("operation no longer awaiting approval or expired")

// ErrCoverageChanged reports that a new standing approval would approve other
// pending requests than the reviewer was shown.
var ErrCoverageChanged = errors.New("pending requests covered by this approval changed since review")

// Decide consumes an unexpired one-off approval or denial.
func (s *Store) Decide(ctx context.Context, id, actor string, approve bool) error {
	_, err := s.decide(ctx, id, actor, approve, nil, nil, "")
	return err
}

func (s *Store) decide(ctx context.Context, id, actor string, approve bool, options *ApprovalOptions, current func(Operation) bool, shown string) (int, error) {
	status := OperationDenied
	if approve {
		status = OperationReady
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, "UPDATE operations SET status=? WHERE id=? AND status='pending' AND expires>?", status, id, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, ErrNotPending
	}
	var covered []Operation
	if approve && options != nil {
		o, err := s.decode(tx.QueryRowContext(ctx, "SELECT id,status,payload FROM operations WHERE id=?", id))
		if err != nil {
			return 0, err
		}
		grant, err := s.saveGrant(ctx, tx, o, *options)
		if err != nil {
			return 0, err
		}
		if err := event(ctx, tx, id, "approval-"+options.Scope, actor); err != nil {
			return 0, err
		}
		if covered, err = s.coveredPending(ctx, tx, grant, current); err != nil {
			return 0, err
		}
		if current != nil && coverageDigest(covered) != shown {
			return 0, ErrCoverageChanged
		}
		for _, c := range covered {
			if err := s.approveByGrant(ctx, tx, c, grant, actor); err != nil {
				return 0, err
			}
		}
	}
	if err = event(ctx, tx, id, status, actor); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if approve {
		s.signalReady()
	}
	return len(covered), nil
}

// approveByGrant queues a pending request under a standing grant the actor
// just created, recording the grant as its authority as Submit does.
func (s *Store) approveByGrant(ctx context.Context, tx *sql.Tx, o Operation, g ApprovalGrant, actor string) error {
	o.ApprovalScope, o.ApprovalGrant, o.ApprovalGrantSource = g.Scope, g.ID, g.OperationID
	o.Status = OperationReady
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	encrypted, err := s.sealOperation(ctx, tx, o.ID, b)
	if err != nil {
		return err
	}
	r, err := tx.ExecContext(ctx, "UPDATE operations SET status='ready',payload=? WHERE id=? AND status='pending'", encrypted, o.ID)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return errors.Join(err, fmt.Errorf("operation %s no longer awaiting approval", o.ID))
	}
	if err := s.saveSummary(ctx, tx, summary(o)); err != nil {
		return err
	}
	return event(ctx, tx, o.ID, "ready", actor)
}

// Claim atomically marks one unexpired operation running before any network dispatch.
func (s *Store) Claim(ctx context.Context) (Operation, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if _, err = tx.ExecContext(ctx, "INSERT INTO events(operation,kind,actor,time) SELECT id,'expired','gateway',? FROM operations WHERE status IN ('pending','ready') AND expires<=?", now, now); err != nil {
		return Operation{}, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE operations SET status='expired' WHERE status IN ('pending','ready') AND expires<=?", now); err != nil {
		return Operation{}, err
	}
	o, err := s.decode(tx.QueryRowContext(ctx, "UPDATE operations SET status='running' WHERE id=(SELECT id FROM operations WHERE status='ready' ORDER BY created,id LIMIT 1) RETURNING id,status,payload"))
	if errors.Is(err, sql.ErrNoRows) {
		if commitErr := tx.Commit(); commitErr != nil {
			return o, commitErr
		}
		return o, err
	}
	if err != nil {
		return o, err
	}
	if o.ApprovalGrant != "" {
		grant, err := s.activeGrant(ctx, tx, o.ApprovalGrant)
		if err != nil {
			return o, err
		}
		// Grant IDs are reused on renewal; only the original consent may dispatch
		// this call. Missing consent attribution fails closed.
		if grant == nil || o.ApprovalGrantSource == "" || grant.OperationID != o.ApprovalGrantSource {
			if _, err := tx.ExecContext(ctx, "UPDATE operations SET status='denied' WHERE id=?", o.ID); err != nil {
				return o, err
			}
			if err := event(ctx, tx, o.ID, "denied", "approval-grant-unavailable"); err != nil {
				return o, err
			}
			if err := tx.Commit(); err != nil {
				return o, err
			}
			s.signalReady() // A denied head does not prove the rest of the queue is empty.
			return Operation{}, sql.ErrNoRows
		}
	}
	if err = event(ctx, tx, o.ID, "running", "gateway"); err != nil {
		return o, err
	}
	return o, tx.Commit()
}

// Finish persists the outcome and corresponding audit event atomically.
func (s *Store) Finish(ctx context.Context, o Operation, status string, result json.RawMessage) error {
	if status != OperationSucceeded && status != OperationFailed && status != OperationUnknown && status != OperationDenied {
		return errors.New("invalid terminal status")
	}
	o.Result = result
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	encrypted, err := s.sealOperation(ctx, tx, o.ID, b)
	if err != nil {
		return err
	}
	r, err := tx.ExecContext(ctx, "UPDATE operations SET status=?,payload=? WHERE id=? AND status='running'", status, encrypted, o.ID)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("operation %s not running", o.ID)
	}
	if err = event(ctx, tx, o.ID, status, "gateway"); err != nil {
		return err
	}
	return tx.Commit()
}

// EventSequence returns the latest committed audit sequence, or zero for an empty ledger.
// The primary-key maximum is an indexed lookup, without reading event payloads.
func (s *Store) EventSequence(ctx context.Context) (int64, error) {
	var sequence int64
	err := s.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(sequence),0) FROM events").Scan(&sequence)
	return sequence, err
}

// Events returns the most recent payload-free audit events.
func (s *Store) Events(ctx context.Context) ([]Event, error) {
	return s.OperationEvents(ctx, "")
}

// OperationEvents returns recent events for a request, or all events when id is empty.
func (s *Store) OperationEvents(ctx context.Context, id string) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT sequence,operation,kind,actor,time FROM events WHERE (?='' OR operation=?) ORDER BY sequence DESC LIMIT 200", id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.Sequence, &e.Operation, &e.Kind, &e.Actor, &e.Time); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

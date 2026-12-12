# Gateway architecture

Start at [`newAccount`](../cmd/mcp-gateway/main.go). Each owner gets a SQLite
store, an `upstream.Manager`, a `gateway.Gateway` and a `reviews.Service`.
Outside the demo, each account starts its review worker even if no GitHub App
is enabled. The process shares the HTTPS origin, browser
login, Amp token verifier and host review slots. Keep the file lock: the workers
assume one process on one volume.

| Change | Start here | Boundary |
| --- | --- | --- |
| Account selection | [cmd/mcp-gateway](../cmd/mcp-gateway/) | Wires the services and routes requests. [browserauth](../internal/browserauth/) owns browser login and sessions. |
| MCP tools and dashboard | [gateway](../internal/gateway/) | Coordinates policy, persistence and dispatch. [webui](../internal/webui/) shares presentation with login. [policy](../internal/policy/) suggests permissions. |
| Provider access | [upstream](../internal/upstream/) | Owns MCP sessions, OAuth refresh, relay transport and adapter execution. Each manager uses its own account's credential store. |
| GitHub reviews | [reviews](../internal/reviews/) | Owns a separate job lifecycle. It depends on the store and runs independently of the MCP operation worker. |
| Durable transitions | [store](../internal/store/) | Owns transactions, encryption and recovery of interrupted claims. It knows neither the HTTP handlers nor the provider clients. |

## Routing selects an account. Authentication proves access.

[accounts.go](../cmd/mcp-gateway/accounts.go) looks up a verified Amp user ID
before provisioning, binds each database to its owner and derives isolated
account keys. Browser login requires a user actor in the configured workspace.
Never match accounts by email or create one from an unverified workload claim.

[account_routing.go](../cmd/mcp-gateway/account_routing.go) can read a user ID
before signature verification to select a handler. [amp.go](../internal/gateway/amp.go)
verifies the token and checks the owner and thread (`agentOf`). Private connections
also require signed evidence of a private, non-multiplayer thread with no outside
influence. A webhook URL likewise selects a handler: [webhook.go](../internal/reviews/webhook.go)
checks the signature and repository access.

See [TestRegistryWorkloadRoutingStillVerifiesSignedAccountClaims](../cmd/mcp-gateway/accounts_integration_test.go).

## A tool call has one path to dispatch

1. **Publish the catalogue.** [commitCatalogue](../internal/gateway/connections.go)
   validates the candidate, persists it before publishing it in memory and clears
   stale [drafts and proposals](../internal/gateway/tickets.go). A scoped change
   revokes queued and standing authority for that connection. A full save revokes
   both across the account. Discovery alone cannot authorize a tool.
   [Store.saveCatalogue](../internal/store/store.go) rejects both kinds of save
   while any operation in the account is running. That keeps the checked
   configuration stable after `Gateway.Run` releases its lock to dispatch.
2. **Record intent.** [submit](../internal/gateway/gateway.go) checks the caller,
   tool and pinned schema. It records the arguments, identity and configuration
   bindings with the operation. [Admission limits](../internal/store/admission.go)
   can refuse new work without preventing completion of existing work.
3. **Decide.** Single and bulk decisions use `decide` on stored requests. Bulk
   approval is once per request. For standing trust, [grants.go](../internal/store/grants.go)
   computes which other pending calls the grant covers. Inside the approval
   transaction, [Store.decide](../internal/store/store.go) compares that set
   with what the owner saw.
   The browser cannot supply replacement arguments.
4. **Claim.** [Store.Claim](../internal/store/store.go) atomically takes ready work
   and rechecks any grant it relies on. Revoking trust can stop a queued call
   that depended on it, but cannot recall a running call or undo direct approval.
   Before dispatch, `Gateway.Run` uses `boundTool` to check the tool binding and
   any stored connection binding against the live catalogue.
5. **Finish.** An MCP result with `IsError` means `failed`. A call error without
   a reliable outcome means `unknown`. On restart, interrupted running operations
   become `unknown` too. Never replay them automatically.

See [TestApprovalGrantRevocationAtClaim](../internal/store/grants_test.go) and
[TestApprovalAndClaimSingleWinner](../internal/store/store_test.go).

### What changes across backends

- [Native integrations](../internal/gateway/integrations.go) can issue a
  [single-use lease](../internal/store/leases.go) instead of returning a credential
  in MCP output. The store checks caller identity at redemption. [fly](../internal/fly/)
  handles token attenuation.
- [Manager.Call](../internal/upstream/upstream.go) receives the operation ID and
  expected JavaScript artifact binding in its context. The binding is empty for
  remote MCP and relay calls. For [JavaScript](javascript.md), [jsintegration](../internal/jsintegration/)
  defines the bundle, [jsruntime](../internal/jsruntime/) runs it, and the
  [broker](../internal/upstream/javascript.go) mediates HTTP calls with a separate
  [attempt journal](../internal/store/http_attempts.go).
- For a [local relay](local-relay.md), the [dashboard](../internal/gateway/relay.go)
  pins the device key after code comparison. [The transport](../internal/upstream/relay.go)
  verifies a fresh challenge and runs MCP over the device's outbound WebSocket.
  A mid-call disconnect leaves the outcome unknown. On the [Mac](../companion/macos/Sources/),
  `AmpRelay` owns menu controls, `RelayCore` the protocol and tool switches,
  `MessagesReader` read-only access to Messages and `ContactsBook` Contacts
  search, reads and edits.

## Reviews recover from checkpoints

The [review ledger](../internal/store/reviews.go) deduplicates deliveries and
uses a revision on each update to reject stale workers. [worker.go](../internal/reviews/worker.go)
claims jobs, excludes active pulls and checks [Blocker](../internal/reviews/reviews.go).
An unknown review pauses new claims for that account, even on unrelated PRs.
A definite rejection should fail the job rather than pause the queue.

[review.go](../internal/reviews/review.go) prepares the run, coordinates the
second reviewer and settles the outcome. Shutdown differs from explicit
cancellation: [recovery.go](../internal/reviews/recovery.go) uses saved thread and
check state to reconcile interrupted work. For example, a saved first answer can
still publish after interruption during escalation. Never repeat an ambiguous
publication. Use `Job.Timing` for queue and execution durations and `trackPause`
for unknown intervals. See the [review lifecycle](reviews.md) and
[TestAmbiguousWritesRecoverWithoutReplay](../internal/reviews/reviews_test.go).

## Encrypted record names are persistent data

The `tokens` table holds more than OAuth grants. The store authenticates each
payload with `token:` plus its row ID. Renaming a row without decrypting and
resealing it breaks reads. Use [the store's keys](../internal/store/keys.go)
for settings and [credential methods](../internal/store/store.go) for OAuth.

| Row ID | Owner and contents |
| --- | --- |
| `account-identity` | Registry: the database owner's Amp user ID |
| `accounts`, `account-provisioning` | Primary database only: linked accounts and an interrupted provisioning marker |
| `amp-api-oauth/v1` | [Amp projects](../cmd/mcp-gateway/amp_projects.go): owner's API token |
| `reviews/config/v1`, `reviews/pending/v1` | Reviews: configuration and repositories awaiting approval, separate from queued jobs |
| `javascript-installation:<connection>` | Installation generation for a statically configured adapter |
| `<connection>:<binding>` | Upstream OAuth grant. `credentialKey` requires 64 lowercase hex digits for the binding. Use `LoadCredential`, `SaveCredential` and `Reauthorize`. |

Catalogue data, secrets, standing approvals, leases, operations, HTTP attempts
and review jobs have their own tables. Keep their transitions in the store so
callers cannot separate a decision from the writes it authorizes.

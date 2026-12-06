# Governed JavaScript integrations

Owners can upload small JavaScript API adapters as ordinary gateway tools.
They use the existing discovery, browser review, policies, standing grants, atomic
operation claims and durable results. No MCP subprocess, container or Fly Machine
is created per integration or call. This is source-only JavaScript, not Node.js or
an arbitrary npm/MCP runner. Agents can propose source for owner review; composition
and agent self-installation are not implemented.

## Propose an adapter from Amp

Call `propose_integration` with `bundle` (the upload format below) and `secret_ref`
(a stored secret ID or unique display name). Exact IDs take precedence over names;
ambiguous names are rejected. Never include a credential value. The owner must
already have saved the secret in **Secrets**. Private secrets and private
connections can only be proposed from a verified private solo thread.

The tool returns `review_url` and `expires_at`, without installing or executing code.
The owner opens the link to inspect the verified requester, resolved secret ID and
label, broker injection field, HTTPS origin, source, schemas and exact HTTP grants
(including pinned `Params`). **Install integration** saves only the secret reference
and redirects to the existing **Tools & permissions** review. Refresh tools and
save that review before any tool can be called. **Discard proposal** changes nothing.

An existing owner-managed bundle ID proposes a replacement, clearly marked on the
review page; remote or operator-installed connections cannot be replaced. Approval
replaces source and credential binding and pauses old tools until a fresh review.
Proposals are immutable, expire after ten minutes, and are discarded on restart or
any saved catalogue change, including secret changes. At most 32 proposals per owner
are retained, each limited to 1 MiB. Browser decisions apply the stored proposal,
not form-supplied source or settings. Proposal and decision events are audited;
code and credential values are not written into those events.

## Manage integrations

Open **Integrations → JavaScript → Manage integrations** for the overview, following
the same overview and **Configure** pattern as Reviews. Ask Amp to propose an
adapter; current, unexpired proposals appear under **Awaiting review**. Installing
still leads to the separate **Tools & permissions** review before calls are allowed.

Installed adapters show their secret reference and status: **Active**, **Needs review**,
**Disabled**, or **Secret unavailable**. **Configure** opens the API origin, broker
injection setting, source and HTTP capabilities, with links to tool permissions,
call history and connection settings. Operator-installed adapters are visible here
but their source and credentials remain controlled by gateway configuration.

## Upload an adapter

For manual setup, choose **Upload bundle manually** on the JavaScript overview. Choose one JSON file and select a
stored secret (or enter a separate credential). The file contains only `ID`, optional `Account` label, `Origin`,
optional `Auth`, `Source` and `Tools` (see the form's inline example). `Tools` use the manifest
format below. Uploads reject unknown fields, including paths, credentials,
generation IDs and policy settings. Limits are 1 MiB for the file and 256 KiB
for source. Uploading validates metadata but does not evaluate code or call the API.

Examples include a JSON REST [GitHub issue adapter](../examples/github-issues.js)
([manifest](../examples/github-issues.json)) and an XML/form-encoded
[Namecheap read-only domain-list adapter](../examples/namecheap.js)
([manifest](../examples/namecheap.json), setup notes in [Namecheap](dev.md#namecheap)).
For the GitHub example, use a disposable repository:

1. Replace `OWNER/SANDBOX-REPO` in **both** files. Grants are exact paths, not
   templates or wildcards. Package the source inline for browser upload:

   ```sh
   jq --rawfile source examples/github-issues.js \
     '{ID, Account, Origin: .JavaScript.Origin, Auth: .JavaScript.Auth, Source: $source, Tools: .JavaScript.Tools} | with_entries(select(.value != null))' \
     examples/github-issues.json > github-issues-upload.json
   ```

2. Add a repository-scoped bearer token under **Secrets**, then select it when
   uploading the file. Never embed a token or secret reference in source or the
   JSON bundle: the browser binds the secret separately. The adapter stores only
   its `SecretRef`; the credential remains encrypted in the owner's secret store.
   A separate inline credential is still supported for existing workflows.
   No gateway restart is required. Other owners have separate catalogues and credentials.
3. On **Tools & permissions**, click **Refresh tools**. Inspect source, schemas,
   exact HTTP grants and artifact digest. New tools require approval even if the
   connection default allows future tools; existing blocks remain blocked.
   Keep `createIssue` on `require_approval`; optionally allow `listIssues`.
   Save the review to make tools available.
4. Discover `github-issues.listIssues` / `github-issues.createIssue` through the
   normal Amp gateway connection. Approve or deny writes in the browser; inspect
   the operation's **HTTP attempts** afterward.

The installed adapter also appears in the normal **Connections** list. To update,
ask Amp to propose a replacement for the same ID. Alternatively, open **Configure**
(or follow **Settings → Manage integration** from its connection), then choose
**Upload a replacement bundle manually**. Upload the same ID;
keep the selected secret, select another, or clear the selection and enter a
separate credential. Leaving both fields blank retains the current binding. Every
replacement pauses old tools until you refresh tools and save a fresh review,
even for identical source or a reversion. Saving cancels queued requests and
standing approvals; running operations must finish first. Stale replacement forms
are rejected. Disable and remove use the standard connection controls.

Discovery and connection tests do not execute the bundle or contact the API.
The example is exercised against a fake provider; live GitHub consent and writes
have not been validated. There is no browser editor, agent self-installation,
version-history/rollback UI, OAuth, npm or composition.

### Stored-secret authorization

Selecting a secret and reviewing the tools delegates its use only through the
adapter's declared HTTP capabilities. It does not grant raw-secret redemption to
the agent or expose the value to JavaScript. The secret's `require_approval` /
`allow` policy controls raw redemption; adapter calls use their own tool policies.
A secret's `deny` policy or disabled state blocks adapter use too. Any private-thread
restriction on the secret also restricts the adapter, independently of its editable
thread setting. Existing results become permanently private when the adapter inherits
that restriction; rebinding or removing the adapter does not expose its history.

Changing a referenced secret's value, policy or restrictions invalidates dependent
tool reviews, queued operations and standing approvals. Restoring an earlier value
or removing/recreating the secret does not restore old consent. Refresh tools and
save a new review before running again. Missing, denied, disabled or unsuitable
secrets leave the integration manageable but unable to run, even if its tools are
reviewed again. API credentials must be at most 16 KiB with no line breaks; the
Secrets store can hold larger or multiline values for other purposes. Header-bound
credentials must also be valid HTTP header values; form credentials are URL-encoded
instead. Renaming a secret does not invalidate adapter reviews.

References are supported for owner-uploaded adapters. Operator-installed adapters
continue to use their startup credentials. Secret values are resolved only into
the runtime manager's connection copy, never copied into the persisted adapter.
The existing broker injects them after journaling sanitized request intent.

### Operator-installed alternative

The connection manifest can still be added to the primary owner's `Connections`
in startup config, with a repository-scoped `GITHUB_ISSUES_TOKEN` environment
variable. `SourceFile` is read once at startup, relative to the gateway working
directory (absolute paths also work). Mount the file or include it in a custom
image; the standard image does not copy examples. Restart, then use the same
Tools & permissions review. Static installations belong only to the primary
owner, remain controlled by startup config and cannot be replaced through upload.

## Authoring contract

Export named `function handler(args, ctx)` functions, optionally `async`. Arguments
and return values must be JSON and satisfy the manifest's input/output schemas.
Integers beyond ±(2^53−1) would round in JavaScript, so arguments containing them
fail before dispatch; declare large identifiers as strings. Schemas may reference only their own document. Functions, cyclic values and `undefined` are not valid final results. Bundle dependencies ahead of time:
module imports, `require`, Node globals and standard-library modules are unavailable.

The only host capability is `await ctx.http.request({method, path, query?, headers?,
form?, body?, responseType?})`, returning `{status, body}` by default or `{status, text}`
when `responseType` is `"text"`. `body` and `form` are mutually exclusive: `body`
sends JSON with `application/json` (the default) or an `application/*+json` media
type, optionally with media-type parameters. Form media types require `form`,
which sends `application/x-www-form-urlencoded`
on body-carrying methods (`POST`, `PUT`, `PATCH`, `DELETE`). Requests must be
sequential, with at most one outstanding request. An HTTP error status is data:
the adapter must check it. Invalid JSON (in default mode), invalid UTF-8 (in `"text"`
mode), oversized or lost responses, and JSON responses with integers beyond ±(2^53−1),
abort the operation. Only `Accept` and `Content-Type` headers are accepted from
JavaScript; duplicate parameter names (case-insensitively across `query` and `form`)
are rejected.

The broker supplies the fixed HTTPS origin and stored credential: `Authorization: Bearer <token>`
by default, a custom header when `Auth` sets `{"Header": "X-Api-Key"}`, or an
`application/x-www-form-urlencoded` field when `Auth` sets `{"Form": "ApiKey"}`
(never in URL query strings). JavaScript cannot select another connection, owner,
origin, credential header/field, cookie or proxy. Each request must match one of
the selected tool's `HTTP` grants (`Method`, exact `Path`, and any pinned `Params`
entries matched against `form` when present or `query` otherwise). Unpinned parameters
and JSON bodies remain adapter-controlled: use `Params` to pin RPC dispatch fields
(such as `Command` or `Action`), and do not grant broad GraphQL or proxy endpoints
unless that authority is intended. Redirects are returned, never followed. Destinations
use the gateway's public-IP DNS/dial checks; private, loopback and link-local addresses
are rejected.

## Isolation and limits

A fresh QuickJS-NG Wasm instance runs each call inside wazero in the gateway
process. Only trusted compiled engine code is cached; JS heaps and globals are
never pooled. The pinned engine is `go-quickjs-wasi-reactor v0.15.1` (embedded Wasm
SHA-256 `718f30dac3b2b42f2ab18d622f8ca11139e193e40f941519165710e4a9b168a3`),
with wazero `v1.12.0`. The runtime ABI participates in the artifact binding.
The form/text HTTP protocol is `json-v2`; bundles reviewed under `json-v1`
require a fresh Tools & permissions review after upgrading.

| Resource | Limit |
| --- | --- |
| Active guest instances, across accounts | 2 |
| Wasm linear memory / QuickJS heap | 64 MiB / 32 MiB per instance |
| Guest turn / cumulative guest execution | 1 second / 5 seconds |
| Invocation, including admission wait and HTTP | 30 seconds |
| Each HTTP request / requests per invocation | 10 seconds / 10 |
| Source / input / final output | 256 KiB / 64 KiB / 256 KiB |
| Request JSON envelope / HTTP response body | 64 KiB / 1 MiB |
| Aggregate request envelopes + response bodies | 4 MiB per invocation |
| Journal response envelope / aggregate plaintext | 2 MiB / 8 MiB per operation |

Parsing, evaluation, promise jobs, native builtins and serialization run under
cancellable guest-turn deadlines. Host HTTP runs outside those turns. Guests
receive no filesystem mounts, environment, stdio, sockets, host clocks or host
randomness. JavaScript's built-in Date/Math facilities are not a host capability.

This is software isolation, **not a VM or OS security boundary**. A wazero/runtime
escape or a gateway bug can compromise the shared process. Runtime pages also do
not bound total Go-process RSS: compiled code, HTTP buffers, engine allocations
and the rest of the gateway need headroom. Measure production memory/concurrency
before enabling production workloads on the configured Fly allocation. No production capacity
or escape resistance is certified by the local tests.

## Governance, outcomes and upgrades

Uploaded source and its generation are saved atomically in the owner's encrypted
catalogue, which remains authoritative across restarts. Static source is read once
at startup; saving the file later cannot change an in-flight call. Removing a
static installation from startup config removes its tools; a saved catalogue
cannot restore that old code. Startup IDs cannot overwrite owner-uploaded bundles.
Reviewed tools pin the complete source/manifest, runtime ABI, credential and
installation generation. Changes disable execution until a new browser review;
changed permissions fall back to approval and existing blocks remain blocked.
A → B → A and removal/reinstallation do not resurrect old consent.

The worker claims the parent operation before executing JS. Before each possible
HTTP send, the broker rechecks authority and durably appends a sanitized intent
with the full destination URL, effective allowed headers and non-secret `form` or
`body`. It injects the credential header or `Auth.Form` field only afterward. Known
JSON or UTF-8 text responses are encrypted in the ordered journal; credentials and
arbitrary response headers are omitted.
Request/response bodies can contain sensitive application data and remain visible
to the authenticated owner. An upstream that echoes a secret can still put it in
its response; this is not general secret redaction or information-flow control.

Local failures before any possible HTTP dispatch are `failed`. Transport loss,
timeout, an exception or invalid final output after a possible dispatch is
`unknown`, even when earlier subrequests have known responses. The journal is an
inspection aid, not a replay queue. HTTP transport retries are disabled; neither
restart nor resubmitting the same operation replays uncertain effects. A fresh
operation is new authority and can duplicate an earlier effect: inspect provider
state before intentionally trying again.

Back up the SQLite database before upgrading. Journaled operations deliberately
use an encryption binding older binaries cannot read. Do not roll back an older
binary over a database containing these operations: restore a compatible offline
backup instead, and reconcile any writes that occurred after that backup.

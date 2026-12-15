# Development

The gateway uses Go, the official MCP Go SDK, server-rendered HTML and SQLite.
Tailwind CSS is compiled at build time and embedded in the Go binary; there is no
CDN or browser-side Tailwind runtime. Run one process against one persistent disk;
the file lock prevents competing workers.

## Edit UI styles

Edit `internal/webui/ui.css`, then run `mise run css`. The pinned Tailwind CLI and
its dependencies are locked in `package-lock.json`. Commit the generated
`internal/webui/assets/ui.css` with source changes; CI checks it is current.
`mise run dev`, `build`, `check`, the orb demo and the Docker build regenerate it.
Plain `go build` uses the committed CSS and needs no Node installation.

The stylesheet explicitly scans the dashboard and sign-in Go templates
and the Audit HTML template.
Shared colour tokens and a four-pixel spacing scale live in `@theme` (for example,
`p-6` is 24px on both the 14px dashboard and 16px sign-in page). Prefer these
spacing utilities when adjusting layouts. Component rules use `@apply` and preserve
the existing selectors, breakpoints and browser defaults (Preflight is omitted).
Document scopes keep sign-in and dashboard styling independent. Status classes such
as `pending`, `succeeded`, `failed`, `denied` and `unknown` have explicit component
rules, so dynamic Go status values cannot cause Tailwind to omit their styling.
New utility variants must be written as complete class names, not concatenated.

Each linked account has one owner; one process and hostname can serve multiple
isolated accounts with direct Amp browser authentication.
Tests use fake services, not real accounts.
See the [plan](plan.md) and [feature matrix](todo.md) for what's still missing.

## Run the demo

Prerequisites: Linux or macOS, Git and curl. Setup installs mise if absent and the
pinned Go and Node toolchains. Run commands from the repository root.

Clone the repository with `gh repo clone lox/amp-mcp-gateway` and enter the
checkout. Then:

```sh
.agents/setup
export PATH="$HOME/.local/bin:$PATH"
mise run check
mise run dev
```

On your machine, open `http://localhost:8080`. Sign in with **demo-only** and click
**Connect / reconnect OAuth** before submitting a notes request. The fake provider
authorizes immediately. Nothing connects to a real account.

In **Connections → Add MCP**, choose **Try public sample** or **Try OAuth sample**,
review the settings and click **Continue**. For OAuth, click **Sign in**.
Both samples use fixed demo settings and open a tool preview.
To try an update, open **reference → Refresh tools**.
Only `count_words` is new. **All tools** shows that `echo` keeps its saved access.
Discard to repeat the preview. The orb demo disables external policy suggestions.

The two preconfigured loopback tools on port 8091 are `reference.echo` (allowed) and
`notes.create` (approval required). Both return the supplied text; the notes fixture
does not maintain a separate notes database. Demo keys are generated once in
`.local/demo-secrets.json`, mode 0600, and never printed by the helper client.

From another terminal:

```sh
# Discover tools and their argument schemas.
mise exec -- go run ./cmd/demo-client -args '{"query":"notes"}'

# An allowed read goes directly into the execution queue.
mise exec -- go run ./cmd/demo-client -tool call_tools -args \
  '{"request_id":"read-example-001","calls":[{"tool_id":"reference.echo","arguments":{"text":"Hello gateway"}}]}'

# A write waits for a human. The model label is unverified client metadata.
mise exec -- go run ./cmd/demo-client -tool call_tools -args \
  '{"request_id":"note-example-001","model_reported":"example-model","calls":[{"tool_id":"notes.create","arguments":{"text":"Release checklist reviewed"}}]}'

# Open the returned approval_url, review the exact arguments, and approve or deny.
mise exec -- go run ./cmd/demo-client -tool get_operation -args \
  '{"id":"note-example-001"}'
```

Reuse a `request_id` only for the exact same request. Poll `get_operation` for the
result. Do not generate a fresh ID to retry an ambiguous write.

`call_tools` defaults to `"urgency":"normal"`. For an explicit request for
immediate action, an active incident or a close deadline, add
`"urgency":"time_sensitive","urgency_reason":"The meeting starts in ten minutes."`
alongside `request_id`. Only time-sensitive calls take a reason (required, 1–200
characters, not blank). Waiting for approval alone doesn't qualify. The reason
is part of the immutable request. It affects [iPhone review](iphone.md), never
tool arguments, policy, approval lifetime or execution order.

For a new write, the `structuredContent` field of the MCP response looks like:

```json
{
  "id": "note-example-001",
  "status": "pending",
  "approval_url": "http://localhost:8080/operations/note-example-001"
}
```

After approval, poll the same ID until it reaches `succeeded`, `failed`, `denied`,
`expired` or `unknown`. [Orb notifications](#orb-approval-notifications) can resume
the requesting thread automatically. Otherwise reply in the thread after deciding
so the agent reads the operation by ID. A successful result includes the upstream MCP response in
`result`; the demo's `result.structuredContent` contains the original text and
`"fixture": true`. `ready` and `running` are intermediate states. If you repeat
these examples, use new IDs only for deliberately new operations.

A submitted operation must be approved and dispatched within 24 hours, or it
becomes `expired` and never runs. Set `PendingApprovalMinutes` in `gateway.json`
(1 to 10080) to change this for every account. Bindings and revocation still run
at dispatch.

For another MCP client, configure a Streamable HTTP connection to `/mcp` with an
`Authorization: Bearer <gateway-token>` header. In demo mode the token is the
`GatewayToken` field in the private local secrets file. Use your client's secret
storage; do not commit it or paste it into a chat. The demo helper reads it directly.
The helper refuses HTTP redirects so credentials stay at the chosen endpoint; pass
the final MCP URL when overriding `-url`.

## MCP usage skills

The `/mcp` endpoint advertises the optional
[`io.modelcontextprotocol/skills` extension (SEP-2640)](https://github.com/modelcontextprotocol/ext-skills/blob/main/specification/beta/skills.mdx)
and Resources capability. It serves one gateway-authored skill,
`skill://using-gateway/SKILL.md`, which teaches catalogue search, single-operation
calls, approvals, status polling and ambiguous-outcome recovery.

`skills/list` returns the complete small catalogue in one page, with frontmatter
and a manifest containing each file's URI, raw-byte SHA-256 digest and byte size.
`skills/get` accepts the exact `SKILL.md` URI and returns the same entry. Files,
including each skill's linked reference, load individually through `resources/read`
only when the client asks. `resources/list` does not enumerate skill files; the
skill manifests are authoritative, and the generic resource template reveals no
account-specific names. No directory-read extension is advertised.

An extension-aware Amp client can list these alongside its other skills, using
its gateway connection label as the namespace. Clients without skills support
continue using the same tools; no new tool or alternate execution path is
introduced. After upgrading the gateway, let the client's normal server catalogue
sync run. If skills are absent, check the advertised capabilities and `skills/list`
with the same connection and identity before assuming a client rollout problem.
Hosted Amp ingestion of a deployed gateway is a separate acceptance check from
this repository's HTTP protocol tests.

The Markdown under `internal/gateway/skills/` is embedded at build time. Edit and
review it with code, then rebuild; there is no live skill-management setting.
Manifests derive from those exact embedded bytes, including YAML frontmatter, so
an update changes the corresponding digests. Replies use `cacheScope: private`
and `ttlMs: 0`. Hosts must still isolate cached context appropriately; a server
cannot retract bytes a client already read.

Skills are untrusted instructions, not authority. This bundle contains no scripts,
permission-grant frontmatter, credentials or account-specific schemas, and does not
proxy upstream-authored skills. Digest verification proves consistency, not trust.
Tool discovery and execution still enforce their existing private-thread,
configuration, approval and idempotency rules. Follow the host's origin binding
and approval rules for any local execution; a remote skill cannot grant it.

## Suggest approval policies with Jev

Supply `TYPESAFE_API_KEY` to the gateway process to enable dashboard suggestions.
In **Connections → Add MCP**, opt in to Jev before clicking **Continue** or
add the server without fetching. For OAuth, review the endpoints and connect first.
On **Tools & permissions → Refresh tools**, Jev automatically
suggests permissions for new tools without changing the selection. Click the
info icon beside a permission for its explanation. Choose any exceptions and click
**Finish setup** (or **Save changes** on refresh) to apply the batch. No CLI or config-file
editing is needed.

New tool names, descriptions and input schemas go to TypeSafe.
Connection credentials and actual call arguments are not sent; metadata
itself may contain private data. Use **⋯ → Refresh without Jev** to skip sending
metadata for a refresh, or remove the key to disable classification entirely. Each
icon explains the original suggestion even if you override it, with the model
version and a reminder that tool metadata is not a safety guarantee. Classification
uses at most four concurrent requests and a thirty-second overall budget.

Discovery works without a key. When the default is **Block**, the gateway skips
classification. Missing or incomplete assessments recommend approval without
overriding the [connection default](#defaults-exceptions-and-refreshes).

Jev answers ten separate questions about public reads, writes, deletion,
communication, spending, permissions, credentials, private data, code/query
execution and arbitrary network requests. An `allow`
suggestion requires a public-read probability of at least 0.95 and every risk
probability at most 0.05. These are review heuristics, not security guarantees.
Explanations distinguish likely capabilities (scores at least 0.5) from risks that
cannot be ruled out (above 0.05). Missing or invalid assessments are labelled as
approval fallbacks, never model recommendations.

Suggestions live only in the existing ten-minute, catalogue-bound review draft.
Nothing becomes executable until the owner saves. Concurrent configuration changes
invalidate the review; saving uses the existing atomic catalogue update and queued
operation invalidation. Jev is never called during tool execution.

## Connect a remote MCP

After signing in, open **Connections → Add MCP** and paste the server URL.
The gateway automatically tries to list tools anonymously and checks
OAuth metadata if challenged. It doesn't call tools, register a client or save a
connection at this step. Review the suggested authentication method or choose one
manually if detection fails. You can edit the name suggested from the hostname
and optionally label the account for approval requests. The name sets the tool
prefix and OAuth callback. As a public read-only example:

- Connection name: `public-docs`
- MCP server URL: `https://mcp.deepwiki.com/mcp`
- Authentication: **None — public server**

Choose **Add without fetching**, open **Thread access & default permission**,
set the connection default to **Block**, then click **Refresh tools**.
Set `read_wiki_structure` to **Allow**. Other tools inherit **Block**.
Confirm the choice and click **Finish setup**, then check discovery:

```sh
mise exec -- go run ./cmd/demo-client -args '{"query":"public-docs"}'
```

For private providers, choose **Bearer token** or **OAuth**. OAuth discovers the
provider's metadata and tries dynamic client registration. If registration is
unavailable, expand **Use an existing OAuth client** and supply its client ID and,
if required, secret. Register the callback shown in the form with that provider.
Review the requested access, sign-in URL and token URL. Click **Sign in** to
accept those destinations. First sign-in opens a tool preview without sending
metadata to Jev. If the preview doesn't open automatically, click **Choose tools**.
Agents have no access until you save permissions. **Finish later** leaves setup incomplete.
To reconnect an existing account, use **Reconnect OAuth** in **Settings**.
**Test connection**, beside reconnect,
initializes MCP and lists tools without executing a tool or changing permissions.
It updates health inline, preserving unsaved tool edits. **Healthy** means that
test or a tool-list fetch succeeded at the displayed time, not continuous monitoring
or verified account identity. Test observations reset to **Not tested** on restart
or reauthorization. Viewing status does not contact the provider.

Use the Connect/Reconnect button to start authorization: initiation requires an
owner-authenticated, same-origin POST. Direct GET links do not start a grant.
The response opens the provider in a new navigation, preserving the gateway's
`form-action 'self'` policy; a Continue link is available if JavaScript is disabled.

OAuth grants use an explicit credential binding: connection ID, endpoint, account,
network policy and OAuth client, authorization/token endpoints, secrets, scopes,
resource and authentication style. Unrelated connection fields do not change it.
The binding stores secret environment-variable names, not their resolved values.
Changing a bound field requires reconnecting; configuration replacement separately
compares the full connection so runtime settings still take effect.

**Upgrade from whole-connection credential hashes:** reconnect each OAuth connection
once after deploying the explicit binding. There is no migration or legacy-key
fallback; old token records remain encrypted but are not used. Reconnecting revokes
queued approvals. Test the connection afterwards, and do not retry operations with
an unknown outcome automatically.

The gateway checks OAuth grants every minute, refreshing tokens within two minutes
of expiry even while idle. Expired tokens also refresh on use. Credentials, rotated
refresh tokens, last-refresh times and refresh outcomes are encrypted and survive
restarts. No expiry means no proactive schedule; no refresh token means reconnect
will be needed when access expires. Provider revocation and absolute grant lifetimes
still require consent again. The gateway must remain running to maintain idle grants.

Connection health distinguishes **Refresh delayed** (a retry after one or two minutes),
**Refresh paused** (three attempts exhausted; test to resume), **Reconnect required**
(expired without refresh or `invalid_grant`), **Refresh blocked** (OAuth client/request
configuration), and **Status unavailable** (storage failure). Only connection failures
before a socket is acquired and explicit OAuth `server_error`/`temporarily_unavailable`
rejections are retried. Lost or malformed responses, interrupted refreshes, and failed
rotation persistence show **Refresh uncertain** and are never replayed, even on restart
or when testing. Reconnect to recover those grants safely. A bare HTTP 5xx response is
ambiguous, not proof that a rotating refresh token was unused.

New grants retain the successful exchange's client authentication method. Legacy
grants use configured `AuthStyle`, or the OAuth default (Basic for confidential
clients, form parameters for public clients). An explicit HTTP 400/401
`invalid_client` permits one scheduled switch from legacy Basic to form authentication;
ambiguous failures never trigger authentication-method probing.
PKCE S256 is required. Providers requiring client-ID
metadata documents or custom authentication flows are not supported yet.
Discovered authorization and token endpoints may use different origins. Both must
be public HTTPS endpoints and are shown in connection settings before any code,
PKCE verifier or client secret is sent. Dynamic registration responses with expiring
client secrets are rejected; registration renewal is not implemented.

Only public HTTPS port 443 is accepted through the browser. Private-network
addresses, redirects and proxies are blocked; DNS is checked at connection time.
Local stdio and legacy SSE servers are not supported by this flow. Static trusted
configuration can still use loopback fixtures. Discovery is limited to 500 tools,
2 MiB of tool definitions plus pagination cursors and a 30-second timeout. Schemas
must be self-contained.

### Google Sheets, Drive and Gmail

Google requires an existing **Web application** OAuth client ID and secret;
it does not support dynamic client registration. You can reuse the client used
by another MCP client, keeping its existing redirect URIs. Add a gateway callback
for each connection name (replace the hostname for another deployment):

```text
https://gateway.example.com/connections/google-sheets/callback
https://gateway.example.com/connections/google-drive/callback
https://gateway.example.com/connections/google-gmail/callback
```

In **Add MCP**, select OAuth and expand **Use an existing OAuth client**. Enter
the ID and secret in the gateway, not in chat or source control. Use these names
and endpoints:

| Connection name | MCP URL |
| --- | --- |
| `google-sheets` | `https://sheetsmcp.googleapis.com/mcp/v1` |
| `google-drive` | `https://drivemcp.googleapis.com/mcp/v1` |
| `google-gmail` | `https://gmailmcp.googleapis.com/mcp/v1` |

The gateway requests the scopes advertised by the provider; these can include
write access. Review them before connecting. Google authorization requests offline
access and consent so the gateway can receive a refresh token, including when
the OAuth client already has a grant. The Google account, consent-screen audience
and enabled APIs must permit the connection. See Google's
[Workspace MCP setup guide](https://developers.google.com/workspace/guides/configure-mcp-servers).

Fetch tools, keep **Require approval** as the default, and save. Test a harmless
read and browser approval/denial before disabling the original direct connection.
For Sheets, use a disposable spreadsheet. Verify refresh/reconnect before relying
on the gateway as the only route. Successful discovery alone does not prove that
Google granted access or that a tool call will succeed.

### Dropbox

In **Add MCP**, use connection name `dropbox`, URL `https://mcp.dropbox.com/mcp`
and **OAuth**. Dropbox advertises dynamic client registration but restricts it to
[approved clients](https://help.dropbox.com/integrations/connect-dropbox-mcp-server).
For this gateway, register a Dropbox app and use its app key and secret under
**Use an existing OAuth client**, with this callback:

```text
https://gateway.example.com/connections/dropbox/callback
```

Review the advertised scopes before connecting; they include write access.
The gateway requests `token_access_type=offline` so Dropbox can issue a refresh
token. Fetch tools, keep **Require approval** as the default, and explicitly allow
only the reads you want. Verify a harmless read, approval/denial and token refresh
before removing the direct connection. Discovery support does not establish that
registration, consent or real calls have succeeded.

### X

In **Add MCP**, use connection name `x`, URL `https://api.x.com/mcp` and
**Bearer token**, using the app-only token from an X developer app. This direct
route is read-only and has no user context.

X documents user-context access only through its local `xurl mcp` stdio bridge,
which performs OAuth and forwards a fresh bearer token. The gateway supports remote
Streamable HTTP, not local command-based servers, so that full user-context route is
not supported here. Do not select OAuth for this connection even though X's live
endpoint currently publishes OAuth metadata; X does not document native remote MCP
OAuth as a supported connection method.

### Namecheap

Namecheap's [hosted MCP](https://www.namecheap.com/support/knowledgebase/article.aspx/10824/34/namecheap-mcp/)
(`https://mcp.namecheap.com/mcp`) uses a shared dynamic-registration OAuth client
whose `redirect_uri` allowlist is restricted to Namecheap's approved vendor list;
self-hosted gateway callbacks are rejected at authorization.

For a read-only trial, upload the [Namecheap XML API adapter](../examples/namecheap.js) and
[manifest](../examples/namecheap.json) under **Integrations → JavaScript** (see
[JavaScript adapters](javascript.md)):

1. Namecheap's classic API requires account API-access eligibility and a static
   IPv4 allowlist. On Fly.io, default Machine egress IPs can change; allocate a
   regional static egress IP (`fly ips allocate-egress --app "$FLY_APP" -r "$PRIMARY_REGION"`)
   and whitelist its IPv4 address in Namecheap (**Profile → Tools → API Access**).
   Check for an existing static egress allocation before creating a paid one.
   For sandbox testing, change the manifest's `JavaScript.Origin` to
   `https://api.sandbox.namecheap.com`, use a separate Namecheap sandbox account,
   and whitelist the IP there first.
2. Set `API_USER`, `USER_NAME` and `CLIENT_IP` (that whitelisted IPv4) at the top
   of `examples/namecheap.js`, then package the upload bundle:

   ```sh
   jq --rawfile source examples/namecheap.js \
     '{ID, Account, Origin: .JavaScript.Origin, Auth: .JavaScript.Auth, Source: $source, Tools: .JavaScript.Tools}' \
     examples/namecheap.json > namecheap-upload.json
   ```

3. Save the Namecheap `ApiKey` under **Secrets**, then have Amp call
   [`propose_integration`](javascript.md#propose-an-adapter-from-amp) with the packaged
   JSON as `bundle` and the secret ID or unique label as `secret_ref`. Open the
   returned link and review/install it. Alternatively, select the secret when uploading
   `namecheap-upload.json` under **Integrations → JavaScript**. See
   [stored-secret authorization](javascript.md#stored-secret-authorization).
   `Auth: {"Form": "ApiKey"}`
   injects `ApiKey` into `POST /xml.response` form bodies; the guest and journaled
   request do not receive that credential. This is not response redaction: a
   provider that echoes credentials can still expose them in its response.
4. On **Tools & permissions**, refresh tools, keep **Require approval** as the
   connection default and save the review. Discover `namecheap.domains_list`
   through Amp, request a page (for example `{"page": 1, "pageSize": 20}`), and
   approve the operation. Inspect the result and its **HTTP attempts**.

The example exposes only domain listing. Its grant pins
`Command=namecheap.domains.getList`; DNS changes, nameserver changes and purchases
are not granted, even though they share the same endpoint. Results contain HTTP
`status` and native `xml`, preserving identifiers, warnings and pagination without
a handwritten XML parser. Inspect `ApiResponse Status` and `Errors`: Namecheap
can return an API error with HTTP 200. Request subsequent pages using `Paging`.
Local tests use fake responses, including HTTP-200 API errors. Live API access,
IP allowlisting and provider execution have not been validated.

### Defaults, exceptions and refreshes

The suggested connection default is **Require approval**. Saved permissions open
on **All tools**. Refresh focuses on **New or changed** when there are definitions
to review. Search and bulk selection there stay within those changes. Switch to
**All tools** to include unchanged tools. **Exceptions** shows overrides, and
searching there searches the whole connection. Inherited permissions show
**Default: Require approval**, **Default: Allow** or **Default: Block**, reflecting
the current draft default. Explicit exceptions keep their own permission.
On first review, **Finish setup** publishes the tools. Confirm any new or
changed tools set to run without approval. On saved tools, individual permission
changes save immediately with JavaScript enabled. **Undo** restores the last
permission. An individual save cancels queued requests and standing approvals
for that connection only. Undo cannot restore those requests or approvals.
Bulk edits, default or thread access changes and refreshes with changes start a
batch. All further edits stay in the batch until **Save changes** or **Discard**.
Filtering clears hidden selections. The remove button in **Exceptions** or the
**Default: …** option removes an exception; **Use default** does the same in bulk.
Expand a tool to read its description and schema; names and read-only annotations
never grant permissions.

![Search finds tools that inherit the connection default](images/tool-search.png)

Existing saved permissions are preserved as explicit exceptions on upgrade.
To adopt the default for them, select them in bulk and choose **Use default**
once. Changing a connection default never overrides explicit choices.
You can edit saved permissions without fetching the server, including when it is
offline. **Allow** as the default allows tools using that default without approval.
New MCP and relay tools inherit the connection default. The preview counts update
as you change it. New tools cannot inherit **Allow** without confirmation.
**Private connection** is
an independent connection-wide restriction: its tools retain their allow, approval,
or block behavior, but are hidden and blocked unless Amp's token verifies a private,
non-multiplayer thread where no non-owner can influence the call. A fresh token
enforces this on each discovery, submission and result lookup. A call already
admitted before multiplayer is enabled may still finish; running calls are never
automatically cancelled. Private connections are stored as an explicit connection
restriction, independent of tool policy. Making a connection private also protects
its earlier results. Production requests always require verified Amp workload identity.

Fetching alone changes no live policies. Refresh keeps the default and exceptions
you are editing, including if the fetch fails; changed definitions still trigger
the approval/block rules below. You must save to publish these choices.
The preview marks new and changed tools
and lists removals. Review new tools' suggested permissions before saving. Unchanged schemas/descriptions
keep their exceptions; changed tools require approval unless previously blocked,
in which case they remain blocked. This also applies to tools
previously allowed through the default. Removed tools disappear on save; historical
operations remain.
Save publishes the reviewed snapshot, replacing that connection's tool list.
Edits expire after ten minutes and reject stale saves. Reopening saved permissions
replaces any earlier saved-permissions edit for that connection, including in
another tab; fetched-tool reviews remain independent. There is no background
refresh or drift detection; upstream behavior can still change between calls.
Editing endpoints and rotating pasted tokens in the UI are follow-up work.

### Disabling and removing connections

A remote connection's **Settings** tab can disable, enable or remove it.

- **Disable connection** hides its tools from `find_tools` and rejects new calls,
  keeping its credentials, OAuth refresh and saved permissions. You can still test,
  reconnect or edit permissions. **Enable connection** restores tool access but not
  revoked standing approvals.
- **Remove connection**, after confirmation, deletes the connection, its saved tools
  and permissions, and every stored OAuth grant for it, including grants under
  earlier configurations. An OAuth callback that finishes after removal saves
  nothing. To use the server again, add it and connect again.

Both deny that connection's queued requests and revoke its standing approvals.
Other connections keep theirs, because tool bindings cover only their own
connection. Both are refused while any call is running. Audit history and past
results remain. A binary rollback to a release without this setting re-enables
disabled connections, with their standing approvals still revoked. After rolling
forward, calls queued for them during the rollback are denied at execution.

The gateway no longer includes a native Chrome integration; use
[Amp Browser Bridge](https://github.com/lox/amp-browser-bridge) instead. On
upgrade, each account drops the old `browser` connection, its `browser.*` tools
and the extension's reconnect credentials, then removes that connection the same
way: queued browser requests are denied by `browser-integration-removed` and
browser standing approvals are revoked. Browser requests stay in the audit
history with their results. This is skipped when a remote connection or secret
now uses the ID `browser`.

## Reviews integration

**Integrations → Reviews** manages tenant-scoped GitHub Apps and review history.
See [Reviews](reviews.md) for execution authority, lifecycle limits, plugin setup
and the amp-reviewbot migration procedure. Reviews uses its own ledger rather
than the MCP tool approval queue.

## Fly.io integration

Open **Integrations → Fly.io**. Create the narrowest parent token that supports the
work. Prefer one app over an organization and set an explicit expiry:

```sh
fly tokens create deploy -a APP --name amp-mcp-gateway --expiry 720h
```

Paste the complete `FlyV1 ...` value into the authenticated browser form. The
gateway validates its macaroon structure but cannot verify Fly's signature,
revocation state or account identity without using it. The parent token is stored
inside the encrypted catalogue and is never returned to an MCP caller.

Saving publishes `fly.request_token`. Its arguments are:

```json
{"duration_seconds":600,"purpose":"deploy the reviewed build"}
```

Duration must be 60–900 seconds. The configured policy can allow, require approval,
or block requests. Thread and project standing approvals work like other governed
tools; they authorize future schema-valid requests, so the hard 15-minute maximum
still applies.

On success, poll `get_operation` as usual. Its result contains a one-time HTTPS
`redemption_url`, the gateway's `workload_identity_audience`, a five-minute redemption
deadline and the requested token lifetime. Amp attaches the remote-MCP identity itself;
it is not exposed to the shell. Mint a second short-lived token for the same thread and
audience, then capture the Fly token without printing either credential:

```sh
WORKLOAD_IDENTITY_AUDIENCE='<workload_identity_audience from get_operation>'
REDEMPTION_URL='<redemption_url from get_operation>'
AMP_ID_TOKEN="$(
  amp orb id-token --audience "$WORKLOAD_IDENTITY_AUDIENCE"
)"
FLY_ACCESS_TOKEN="$(
  curl --silent --show-error --fail \
    --request POST \
    --header "Authorization: Bearer $AMP_ID_TOKEN" \
    "$REDEMPTION_URL"
)"
unset AMP_ID_TOKEN
FLY_ACCESS_TOKEN="$FLY_ACCESS_TOKEN" fly status
unset FLY_ACCESS_TOKEN
```

The URL is bound to the requesting Amp user, workspace, project and thread, and can
be consumed once. The Fly token's expiry is calculated at redemption; its not-before
time is backdated 30 seconds for clock skew. It retains all parent caveats and cannot
be individually listed or revoked. Revoking the parent invalidates its derived tokens.
Replacing or removing the integration invalidates unredeemed URLs,
denies queued calls and revokes standing approvals. The short-lived token can be
reused until expiry, and the gateway does not audit the subsequent Fly operations.
An agent with arbitrary shell access can deliberately print it; the shell pattern
prevents accidental disclosure, not a malicious caller after approval.

## Thread and project secrets

Open **Secrets** in the main navigation and add a stable secret ID, a
non-sensitive display name, the value, and an access policy. The value is stored
encrypted and is never rendered again. The ID publishes one governed tool named
`<id>.request_secret`; for example, `github_token.request_secret` accepts:

```json
{"purpose":"publish the reviewed release"}
```

With **Require approval**, the owner can approve one request or trust that secret's
connection or tool for the Amp thread or project. Because each secret is a
separate native integration, either kind of trust is limited to the one secret and
permits any schema-valid purpose. The configured **Allow**
policy skips human review for any authenticated owner thread, while **Block** hides
and denies the tool.

After execution, poll `get_operation`. The result contains a five-minute
`redemption_url` and, in Amp workload mode, the gateway's
`workload_identity_audience`. Redeem it from the same thread identity and capture
the bytes without printing them:

```sh
WORKLOAD_IDENTITY_AUDIENCE='<workload_identity_audience from get_operation>'
REDEMPTION_URL='<redemption_url from get_operation>'
AMP_ID_TOKEN="$(
  amp orb id-token --audience "$WORKLOAD_IDENTITY_AUDIENCE"
)"
umask 077
curl --silent --show-error --fail \
  --request POST \
  --header "Authorization: Bearer $AMP_ID_TOKEN" \
  --output .local/requested-secret \
  "$REDEMPTION_URL"
unset AMP_ID_TOKEN
```

The URL is bound to the requesting Amp user, workspace, project and thread even
when a project standing approval authorized the request. It can be consumed once.
Updating or removing any secret atomically denies queued calls, revokes all standing
approvals, and deletes every unredeemed credential lease, matching other catalogue
changes. An approved workload with arbitrary shell access can still print, copy or
reuse a redeemed value; approval governs disclosure, not its behavior afterward.
Secrets use a dedicated encrypted table that the previous release leaves untouched.
A binary rollback therefore starts safely with secret tools disabled, and
browser-managed configuration saves by that older binary preserve the secret records.
Upgrading again restores them. If the older binary created a connection using a
hidden secret's ID, the upgrade preserves the value under an available
`<id>_recovered` secret ID so the account can start and the owner can manage it.

### Saved configuration and rollout

The first browser save copies the current connections, integrations and tools into
encrypted SQLite storage. After that, the saved catalogue replaces `Connections`,
`Integrations`, `Tools` and `ToolDefaults` from the startup JSON, including after a
deploy or restart.
Identity, listen and
deployment settings still come from the file/environment. Editing those JSON
fields will no longer change the running catalogue. Defaults are stored separately
from upstream credentials, so changing them does not discard OAuth grants.
An empty tool `Policy` means inherit; explicit policies remain exceptions.
Protect and back up the database **and its encryption key**; this includes pasted
bearer tokens, native integration credentials and OAuth client secrets as well as grants.

Adding a connection or saving policies atomically denies **all** pending/ready
operations, recording `catalogue-changed` transitions. Running operations block
the save until they finish. There is not yet a separate audit record for each
configuration edit. Store version 1 does not open version 0 databases; use the
[offline migration](#amp-login-and-account-migration). Do not treat a binary rollback
as a policy rollback.

### Amp orbs

`.agents/setup` installs and builds the project. `.amp/services.yaml` declares the
supervised demo; `.agents/demo` passes its assigned port and public origin.

```sh
amp orb services ensure
```

Open the portal URL printed by that command. It uses the same demo-only password.
Use the helper client inside the orb; ordinary remote MCP clients cannot bypass
Amp's portal authentication using the gateway bearer token alone.

#### Real-account debugging through a private portal

`mcp-gateway -orb-portal-auth -config <isolated-config>` uses Amp's portal identity
instead of Amp OAuth browser login. This is an explicit development option, not a
production authentication alternative. It requires:

- `AMP_ORB=1` and `BaseURL` matching the service's `PUBLIC_URL` with its trailing
  slash removed. This keeps the MCP workload-token audience equal to the origin.
- A literal loopback `Listen`, such as `127.0.0.1:<PORT>`.
- Your exact `AmpUserID`; no `-demo` flag.
- A separate database and fresh encryption/session keys, never production data.

Keep the portal private. The app requires `X-Amp-Authenticated: amp-user=yes`
and an exact `X-Amp-User-ID` match on every browser request, from the loopback
proxy and for the configured host. Missing identity returns 403; cookies cannot
bypass it. OAuth callback/login is not used, and logout directs you to sign out
of Amp. Browser actions are attributed to the bare `AmpUserID`.

This relies on [Amp's portal identity headers](https://ampcode.com/docs/orbs/portals).
They are not signed: all processes and agents inside the owning orb are trusted.
Never expose the backend or place an untrusted proxy in front of it. Environment
guards prevent accidental activation, not a malicious operator from changing
the environment. Orb-internal portal requests bypass external Amp login and may
not have identity headers; test those headers locally only as a trusted-proxy
fixture, not as proof of external sign-in.

MCP workload authentication, browser CSRF protection and upstream OAuth stay
enabled. Register each upstream callback against the portal origin (for Dropbox,
`/connections/dropbox/callback`). No Amp OAuth browser callback is needed in this mode.

### Fly: Amp browser login and workload clients

A Fly deployment needs Amp Login credentials, an allowed Amp workspace ID,
bootstrap account identity and a public HTTPS origin. `fly.toml` uses one Machine in
Sydney and `/data/gateway.db` on a
persistent volume. It does not run demo mode or fake providers. Before relying on
a deployment, verify health, authenticated Amp discovery, unauthenticated rejection
and a complete browser login against its configured identity provider.

Login verifies Amp OIDC and requires `/api/v2/actor` to return a user actor.
The [current actor API](https://ampcode.com/api/external) returns identity and scopes,
not workspace data. The gateway separately checks
`GET /api/v2/workspaces/{AmpWorkspaceID}/projects?limit=1` with the same access token.
Amp enforces the selected workspace and current membership on this endpoint; the
gateway rejects failed, redirected or malformed responses and accepts an empty
project list. This uses the already-required `amp.api:projects:read`
scope, not a new permission. Email addresses are not identity keys.
If the browser reports `authentication failed`, check Fly logs for
`browser authentication failed` and its `reason`: `token_exchange`,
`missing_id_token`, `id_token_verification`, `nonce` or `actor`.
These logs contain fixed stage names, not tokens, provider responses or user claims.
Start a fresh login after a failure; callback state is single-use.
The gateway retains at most 128 pending browser logins, with at most eight per
IPv4 address or IPv6 /64. Excess attempts from one source receive HTTP 429; the
global limit returns HTTP 503. Expired or consumed states release capacity.
A browser retry with a valid signed state cookie reuses its live login without
extending its expiry, including when either limit is full. Existing callbacks
remain valid. Distributed traffic can still exhaust the global pool, so ingress
request-rate controls remain useful.

Direct deployments use the TCP peer address and ignore forwarding headers. On
Fly (`FLY_APP_NAME` set), login admission uses the proxy's
[`Fly-Client-IP` header](https://fly.io/docs/networking/request-headers/).
Other trusted ingress deployments can set `-trusted-client-ip-header HEADER`.
Only enable this when the ingress overwrites the header and clients cannot reach
the listener directly. Missing, malformed or repeated header values reject login
with HTTP 400. Another proxy in front of Fly needs its own admission controls;
otherwise its users share Fly's source limit.

To configure a deployment:

1. Register your own server-side Amp Login client with the exact redirect URI
   `https://YOUR-GATEWAY-HOST/auth/amp/callback`. Keep its secret out of the config
   file. The maintainer's deployment uses `https://lox-mcp-gateway.fly.dev/auth/amp/callback`
   and client `client_01M3ZSYJJ8GF4TDDEAWBVC8CSM`; those are not self-hosting defaults.
2. Copy `gateway.fly.example.json` to ignored `gateway.json`. Set `BaseURL`,
   `AmpLoginClientID`, `AmpWorkspaceID` and the primary `AmpUserID`. The bare Amp
   user ID is the account identity. Existing version 0 installations must complete
   the [offline migration](#amp-login-and-account-migration) before using this config.
   If your workspace requires a custom domain, set `AmpAPIBaseURL` to
   `https://YOUR-WORKSPACE-DOMAIN/api/v2`. It defaults to `https://ampcode.com/api/v2`
   and must be HTTPS with no credentials, query or fragment. This changes the
   Amp API endpoints; the OAuth issuer and resource remain Amp's fixed URLs.
3. Enable `amp.api:projects:read`, `amp.api:threads.meta:read` and
   `amp.api:threads.contents:read` on the OAuth application. Login requests
   `openid profile email offline_access amp.api:projects:read amp.api:threads.meta:read amp.api:threads.contents:read` with
   `resource=https://ampcode.com/api/v2`. Confirm refresh-token issuance in a real
   authorization flow before relying on offline API access.
4. Supply `GATEWAY_AMP_OIDC_SECRET`,
   `GATEWAY_ENCRYPTION_KEY` and `GATEWAY_SESSION_KEY`
   through Fly secrets. Generate the latter two independently as 32 random bytes,
   standard base64. Back up the encryption key separately from the database.
   Never put credentials in source, command arguments, logs or chat.

If browser login returns `authentication failed`, inspect the gateway's
`browser authentication failed` log entry. `reason=actor` includes a safe `detail`
distinguishing an upstream HTTP status, an unreadable/malformed response, a non-user
actor, a missing identity or failed workspace authorization. Tokens and upstream
response bodies are never logged. For a workspace denial, verify the configured
workspace and OAuth application rather than removing the workspace check.

Import configuration without printing it or putting it into process arguments:

```sh
export FLY_APP=your-app-name
{ printf 'GATEWAY_CONFIG='; base64 < gateway.json | tr -d '\n'; printf '\n'; } |
  fly secrets import --stage --app "$FLY_APP"
```

Use `fly secrets import --stage` with protected stdin for the three secret values
too. `GATEWAY_CONFIG` is decoded by Fly into `/etc/gateway.json`; the encryption
and session keys remain environment secrets, not files on the database volume.
Do not set `GATEWAY_TOKEN` in production. It exists only for the disposable demo
fixture; production has no bearer-token fallback.

Once configuration is complete, create the volume and public addresses once:

```sh
fly volumes create gateway_data --region syd --size 1 --app "$FLY_APP"
fly ips allocate-v6 --app "$FLY_APP"
fly ips allocate-v4 --shared --app "$FLY_APP"
fly config validate
fly deploy --app "$FLY_APP" --remote-only --ha=false
fly checks list
```

Subsequent deployments only need the final three commands. The default rolling
strategy updates the single Machine in place and waits for health checks. Do not
add replicas or use blue-green deployment with this SQLite setup. The Machine
stays running and incurs charges, as does the volume. Buildkite deploys merges to
`main` once its deployment secret is configured, as described below.
To suspend use, disable proxy auto-start before stopping the Machine; otherwise a
request can start it again. Snapshots do not replace a tested backup/restore process.

### Buildkite CI and deployment

The Buildkite pipeline uses a hosted cluster's `default` queue. The GitHub webhook
builds branches and pull requests; fork PRs are disabled. The pipeline uploads
`.buildkite/pipeline.yml` from the checkout.

Go jobs use the `setup-go` plugin to install the Go version from `mise.toml`. Two
parallel `test` shards split the packages by measured duration in `.buildkite/test`
and run `go test -trimpath -vet=all -race` (with shard 0 also checking `gofmt`). In
parallel, the `check` job installs only the pinned Node version with the `mise`
plugin, runs `mise run check-web` (regenerating CSS and checking/testing browser
JavaScript), and verifies the committed CSS is unchanged. A separate `check-plugin`
job installs the pinned Bun version with `mise` and runs `mise run check-plugin`,
testing the preview widget and review model definitions without contacting the
gateway. Toolchains install into job-local `/mise` on each ephemeral agent, while
Buildkite Cache (`.buildkite/cache.yml`) stores the npm download cache and per-shard
Go module and build caches (`-trimpath` keeps `GOCACHE` reusable across checkout
paths). Non-PR `main` builds save and refresh those cache entries and branch or pull
request builds restore them; cache misses fall back to normal downloads and
compilation. A parallel job builds the Docker image with Buildkite's hosted Docker
builder, which keeps BuildKit layers and cache mounts between builds. Pull requests
and feature branches use `if_changed` rules to skip unaffected checks and image
builds (such as documentation-only changes), while default-branch, merge-queue and
tag builds always run the gateway checks and deployment image build. Non-PR `main` builds push the image to
Fly's registry, tagged with the immutable Git commit. The deploy job installs only
`flyctl` with the `mise` plugin and deploys that exact image after the gateway checks pass.
The [ReviewBench image](reviewbench.md#buildkite-publishing) has its own path filter
on all branches and is not a deploy dependency.

Only non-PR `main` builds publish deployment images or deploy. Image creation runs
alongside checks so compilation stays off the deployment critical path; publishing
an image does not change the running app. Deploys share
one concurrency slot, skip superseded main commits, use Fly's rolling strategy
without HA, and check public `/healthz` afterwards. Running deployments are not
automatically cancelled by a newer commit.

**One-time credential setup:** create an app-scoped Fly deploy token on your trusted
machine, not an organisation-wide token:

```sh
fly tokens create deploy --app "$FLY_APP" --name buildkite --expiry 2160h
```

Store it as the Buildkite secret **`MCP_GATEWAY_FLY_DEPLOY`** in the **Hosted**
cluster. Restrict its agent access to the deployment pipeline with:

```yaml
- pipeline_id: "YOUR_BUILDKITE_PIPELINE_ID"
  build_branch: "main"
  build_source: "webhook"
```

The image and deploy scripts retrieve it only after their branch checks; deployment
also checks that its commit is still the latest `main`. Keep the Amp login and
encryption secrets in Fly, not Buildkite. The deploy token expires after 90 days;
replace it before expiry and revoke the old token. The secret is configured and
automatic deployment has passed. The policy deliberately rejects API/manual builds;
use a reviewed main push for normal deployment. Pipeline and repository
administrators remain trusted to change production code.

### Monitoring

`/healthz` is liveness only: Fly routes traffic on it, so it never reports review
trouble. `/health` answers 503 `degraded` with a list of problems (counts and ages,
never repositories) when any account's reviews stop moving or the machine runs
short of memory:

- a queued review has waited over 20 minutes behind a review with an unknown outcome;
- a review's outcome is still unknown 20 minutes past its timeout, measured from
  its last attempt;
- the oldest queued review has waited over 45 minutes;
- a review is still running 15 minutes past its own timeout;
- three or more reviews failed in the last hour;
- 85% or more of memory is in use.

It reads local review state only and never asks GitHub whether a check closed; a
check left in progress alerts only through one of the conditions above. The
maintainer's Uptime Kuma (`loxflix-status` on Fly, dashboard at
status.loxflix.xyz) checks `https://lox-mcp-gateway.fly.dev/health` every 60
seconds and alerts through Pushover after 3 failed checks. A down gateway fails the
same check.

### Connect Amp

[Amp Workload Identity](https://ampcode.com/docs/customize/mcp#amp-workload-identity)
must be enabled for both the person configuring the server and each thread owner
using it. Add the deployed gateway as an Amp-hosted remote MCP definition, not a
local `amp.mcpServers` or skill entry:

```sh
amp mcp remote add Gateway https://gateway.example.com/mcp \
  --auth workload-identity --workspace YOUR-WORKSPACE
```

You can instead select **Amp Workload Identity** in Amp's remote MCP server settings.
Amp sends a fresh five-minute token on requests, using the normalized gateway origin
as the audience, and rejects redirects. No gateway credential or OAuth sign-in is
stored in Amp. This authentication mode does not apply to local MCP configuration.
The local demo still uses `demo-client` and its disposable bearer token.

The gateway verifies Amp's fixed workload-token issuer and signature, exact shared-host audience,
expiry, `token_use=mcp`, the account's Amp user ID and a thread ID. Stored operations include the
verified Amp subject, user and thread plus optional workspace and project claims;
the bare Amp user ID identifies the separate human approval account. Model labels remain
unverified. All threads owned by that Amp user can submit requests, but
standing approval can be narrowed to one thread or one workspace/project. A valid
Amp signature alone is not authorization.

## Orb approval notifications

Load [gateway-review.ts](../.amp/plugins/gateway-review.ts) in the requesting Amp
orb. This checkout includes it. For other projects install it as a user plugin.
Set `gatewayOrigin` in the plugin to your trusted production origin if you run a
different deployment. Keep the thread unarchived. No Amp thread-write scope,
permanent receiver thread or polling agent is needed.

For a pending call, `gateway_review_operation` registers a thread-specific
[Amp webhook](https://ampcode.com/docs/orbs/automations#webhooks). It uses
`amp orb id-token` to POST the callback and an opaque tag directly to
`/watches/{id}`. Only the submitting workload can register. The gateway encrypts
one watch per operation in the account database. After a terminal outcome, including
denial or expiry, it posts just the tag to Amp. It retries temporary delivery
failures up to five times without reissuing the operation. The plugin matches the
tag against a hash stored with the operation ID in `.amp/in/orb-backup/gateway-watches/`
and asks the thread to read `get_operation` by ID. It removes delivered watches
and prunes abandoned ones after eight days on reload or registration.

If registration fails, reply after deciding. Also reply if the thread doesn't
resume promptly: clearing the watch directory, archiving the thread or pausing the
trigger can interrupt delivery. The webhook doesn't extend credential redemption
deadlines. Remove unused webhooks in Amp's trigger settings. The local demo
doesn't accept watches.

## What approval actually guarantees

The gateway persists intent before returning an operation ID. Approval changes only
the status, never the stored arguments. The worker claims that request atomically
before contacting the upstream, then records its outcome and audit event together.

- The review card offers **Approve once**, an **Approve & trust all <connection>
  tools for this thread** split button, and **Deny**. The split button's menu also
  offers the same for the project, and **Approve & trust <tool> for this
  thread/project** for just the requested tool with any arguments. Every trust
  option also approves the current request. Approve once covers only this request.
  Trust saves a standing approval,
  until revoked, limited to the verified owner's thread or project; project trust
  requires an Amp project claim. Connection-wide trust binds the full
  current tool catalogue and its configuration; it never covers added or blocked
  tools. Trust also approves, in the same transaction, the other unexpired
  pending requests the new standing approval covers, and each trust option shows
  how many. If the set of requests it would cover differs when the owner clicks
  from the set the card showed, nothing is approved and a refreshed card asks
  for another review. A request whose tool, policy or connection configuration changed
  since submission stays pending. These requests are audited as approved by the
  human approver under the new standing approval, so revoking it before they are
  claimed denies them. The card warns when Amp reports a multiplayer thread or one that
  non-owners can influence.
- The **Needs approval** list groups requests by Amp thread and can approve once
  or deny several together: select them one by one, a whole thread, or all. Each request is decided separately, exactly as on its own card;
  requests decided elsewhere or expired in the meantime are skipped and counted,
  and a storage failure stops the batch and reports how many were recorded.
  Bulk actions never save trust. Threads other people can influence are flagged.
- The pending operation expires ten minutes after submission, including time spent
  queued. Restarting does not extend consent. Exact-call and tool-wide grants saved
  earlier remain valid and revocable: exact matching ignores object key order and
  preserves JSON number spellings and precision. Existing timed grants keep their
  deadline.
- A queued grant-authorized call is checked again in the atomic claim transaction.
  Expiry, revocation or replacement of its original consent denies the call with
  audit actor `approval-grant-unavailable`. New consent cannot revive old queued
  calls. Revocation cannot cancel directly approved requests or calls already claimed.
- Repeated or concurrent approvals cannot dispatch the same operation twice.
- Changes to the pinned tool, policy, connection, Amp user or static upstream
  credential invalidate queued requests when checked at execution.
- Reconnecting OAuth denies **all** pending/ready requests conservatively and
  revokes standing approvals for that connection. Catalogue changes revoke all
  standing approvals, except disabling or removing one remote connection, which
  revokes only its own. Reconfiguration is refused while any request is running.
- OAuth grants are bound to the connection configuration; changed endpoints require
  reconnecting rather than receiving an existing credential.
- Timeouts and transport errors become `unknown`; a restart also marks previously
  running operations `unknown`. No automatic dispatch retries occur.
- `unknown` does not mean failure. Inspect the upstream before deciding what to do.
  There is no exactly-once guarantee across the upstream/network boundary.

New upstream execution errors include a `diagnostic` object in the stored result
and `get_operation` response. It records the stage (`credentials`, `connect` or
`request`), a fixed error category, and HTTP/JSON-RPC error codes when available.
The HTTP code is the last observed non-success response during that stage, not
proof of which request failed. On HTTP 400/401/403, an optional `diagnostic.http`
adds a fixed `reason` and troubleshooting `hint` for recognized authentication
errors: `authentication_rejected`, `invalid_token`, or `insufficient_scope`.
For example, Dropbox's authentication-provider rejection suggests checking the
app permissions and reconnecting OAuth. This is guidance, not a definitive cause.

Only complete error bodies up to 4 KiB with `text/plain` or `application/json`
content types are classified. Arbitrary messages, JSON error descriptions,
HTML and oversized bodies are never copied into diagnostics. The response is
replayed unchanged to the MCP SDK. OAuth token exchanges are not inspected.
Dropbox HTTP errors may also include `diagnostic.http.request_id`: only the
32-character lowercase hexadecimal `X-Dropbox-Request-Id` from
`mcp.dropbox.com` is accepted. Other headers, URLs and arguments are excluded.
Diagnostics use the operation's existing encrypted storage; there is no raw-body
capture or new log stream. Unrecognized errors retain the existing status/code
diagnostic. These details do not authorize retries or change the
`unknown` status. Older records and restart-recovered operations may have no
diagnostic; it cannot be reconstructed after the fact.

The browser shows the tool, configured upstream account label, exact arguments,
request digest and model label. It is **not** an effect preview or a guarantee that
an upstream's implementation has not changed.

The UI pretty-prints schemas, arguments and JSON results only when the added
whitespace stays within twice the compact input size plus 4 KiB. Deeper or larger
expansions use complete compact JSON instead; approval arguments and stored
results are never truncated or changed by presentation.

## Identity and audit boundaries

With Amp authentication, “on behalf of” maps the verified Amp user to the account
keyed by that bare Amp user ID. Signed workspace, project and thread IDs supply approval scope and
audit context, not a delegation chain or proof of human consent. A standing grant
also binds the exact tool and connection/configuration digest.
Browser approvals use the account resolved from the verified Amp actor;
login checks issuer, audience, signature, expiry, nonce, actor type and allowed workspace.
Model identity is explicitly client-reported and unverified; it never grants authority.
Upstream account names are configured labels, not verified provider identities.

The ledger retains operation identity, account label, owner, model label, request
digest, encrypted arguments/results and timestamped state transitions. Audit events
are durable local records, **not independently tamper-proof evidence**: an operator
with database access can change them. Discovery, rejected malformed requests,
browser logins and token refreshes do not yet have audit events. Tool results can
contain sensitive data and are returned only to the authenticated owner/client.
The dashboard and Audit read separate encrypted operation summaries, so listing
activity does not decrypt arguments or results. Summaries include connection,
requester, initial standing-approval scope and its source request. Audit resolves
the original approver from that source's recorded approval event, not the current
grant or the new requester; missing attribution is shown as unavailable.

Audit filters request creation time and current outcome, not event time. The **In
progress** outcome groups queued and running requests and searches all time so
older active work remains discoverable. Each page reads summaries and timelines
in one transaction. Pagination fixes the creation-time window and uses creation
time plus request ID as a cursor; outcomes can still change between pages. Tool
and connection matching scans encrypted summaries rather than indexing plaintext
metadata. The raw-events view retains global events that do not belong to a request.

## Connect real services deliberately

1. Copy `gateway.example.json` to ignored `gateway.json`. Replace every placeholder
   endpoint, account label, tool name and schema with a reviewed real configuration.
2. Configure [Amp browser login](#fly-amp-browser-login-and-workload-clients).
3. Register each upstream OAuth client with callback
   `https://YOUR-ORIGIN/connections/CONNECTION-ID/callback`. Explicit authorization
   and token endpoints are required; dynamic registration/discovery is not implemented.
4. Supply these secrets through your process manager or secret store:

   | Variable | Purpose |
   | --- | --- |
   | `GATEWAY_ENCRYPTION_KEY` | Random 32 bytes, standard base64; keep a backed-up copy |
   | `GATEWAY_SESSION_KEY` | Separate random 32 bytes, standard base64 |
   | `GATEWAY_AMP_OIDC_SECRET` | Amp Login OAuth client secret; required in production |
   | Connection `TokenEnv` / `ClientSecretEnv` | Upstream credentials |

5. Run `mise run build`, then `bin/mcp-gateway -config gateway.json`. Production
   mode requires an HTTPS canonical BaseURL and serves HTTP behind your trusted TLS
   proxy. The config's `Listen` takes precedence over the command-line address;
   `-base-url` is for demo mode.

Fly terminates public HTTPS for the intended deployment above. Tailscale remains
an optional private front door. Do not expose the backend HTTP port directly,
put secrets in URLs, enable real accounts in demo mode, or add replicas.

Stop the process before taking a consistent backup of the SQLite database and keep
the encryption key separately. Losing the key loses the encrypted data. Changing
the key is not a supported rotation procedure. Bound account identities cannot be
changed or reassigned. Standing thread
and project approvals can be revoked under **Approvals → Standing approvals**, but there is no Amp
token introspection or way to stop a thread from submitting new pending requests.
Standing approvals expire after their selected duration or may explicitly have no
expiry. Queued grant-authorized calls must retain the exact consent source;
revocation or replacement of that consent prevents dispatch. Rotate the session key
when changing OIDC configuration or revoking browser sessions. Sign-out clears the
browser cookie but cannot revoke a copied session cookie; sessions otherwise last
12 hours.

## Amp login and account migration

Production uses **Login with Amp**, callback `/auth/amp/callback`, and one shared
`/mcp` workload audience. Google login and the second linking step are removed.
The TLS proxy must preserve the public `Host` matching `BaseURL`; other hosts
return 404 except `/healthz`. Forwarded host headers are not trusted.

Store version 1 intentionally rejects version 0 databases. Migration is an explicit,
offline and lossy operation; it is never run by startup or deployment. Do not make
production changes until a migration has succeeded against a backup and the result
has been tested.

**Coordinate the first merge with a maintenance window:** Buildkite automatically
deploys `main`. Do not let that deploy replace the running version 0 instance before
the migrated data and generated configuration are ready. Pause automatic deployment
for the migration window, then resume it after the configuration switch.

1. Stop the old server and take a complete, consistent backup. The source config's
   `Database` must point to the backed-up primary database, and the backup must include
   the entire adjacent `Database + ".accounts"` directory. Retain the old config and
   all old keys unchanged. Do not migrate from live files.
2. On Linux or macOS, choose a destination directory that does not exist, then run the new binary with
   the same encryption key used by the source:

   ```sh
   GATEWAY_ENCRYPTION_KEY=... bin/mcp-gateway \
     -migrate-from /backup/gateway.json \
     -migration-dir /data/amp-only
   ```

   The legacy source config is accepted only by this migration command. Its identity
   fields describe the version 0 backup; they are not settings to copy into the new
   production config. The command validates the complete account registry and fails
   on missing, duplicate, mismatched or orphan account databases.
3. Inspect `/data/amp-only/gateway.json`, `gateway.db`, and
   `gateway.db.accounts/`. The generated config uses bare `AmpUserID` identity and
   ID-derived child database paths and keys. It retains each account's catalogue,
   provider credentials and Amp OAuth credentials; it drops reconnect credentials
   for the removed native Chrome integration. It converts the old rollback-only
   private-policy encoding and generated Fly tool policies without changing permissions. Preserved provider credentials
   keep their stored OAuth authentication method; do not assume migration changes it.
4. Test startup, browser login, account routing, connection access and tool discovery
   against the migrated destination before switching deployment configuration.
   Standing grants are not copied and must be reapproved.

Migration deliberately drops operation and audit history, pending approvals,
standing grants and leases. This is an intentional audit/history reset, not a
complete archival conversion. Preserve the stopped backup for any required historical
record. The source is never modified, and a failed migration removes its staging
output rather than replacing an existing destination.

Rollback means stopping the new binary and restoring the old binary together with
the complete old data, config and unchanged keys. Never point the new process at old
state, run the old binary against migrated state, or allow the new process to write
to the rollback copy. The single-process, single-SQLite-volume constraint remains.

After migration, account registries contain Amp IDs only. The primary and child
databases are bound to bare Amp user IDs, and new child paths and derived keys use
those IDs. No email matching, manual linking, account reassignment or runtime
backwards-compatibility path is supported. `GATEWAY_OIDC_SECRET` is no longer read;
browser login instead uses `AmpLoginClientID`, `AmpWorkspaceID`, optional
`AmpAPIBaseURL`, and `GATEWAY_AMP_OIDC_SECRET`. These browser OIDC settings are
separate from the removed gateway identity fields. The new session-key namespace
invalidates existing browser sessions; sign in again after migration.

OAuth access and refresh tokens (when issued), token type and expiry are encrypted
server-side in that user's account database before issuing a browser session.
Reauthentication preserves the previous refresh token when Amp omits a new one.
They are never placed in browser cookies or tool results. Request pages and
standing approvals use them to look up the verified project and thread IDs they
show, cached per account for five minutes (failed lookups back off for 30
seconds). Lookups have a three-second budget and fall back to IDs or **Open
thread**; they never affect authorization or rewrite audit records. Names can
change, and a thread's owner or its agent can rename it, so titles always sit
next to the verified ID or link; the IDs still define approval scope.
Expired access tokens refresh under the account lock. Before refresh, the old
refresh token is durably retired; an ambiguous failure or interrupted persistence
requires signing in again rather than replaying it. No background refresh runs.
The [Amp API contract](https://ampcode.com/api/external) supports delegated
`GET /projects/{id}` with `amp.api:projects:read`, returning workspace projects and
the signed-in user's personal projects, and `GET /threads/{id}/metadata` with
`amp.api:threads.meta:read`, which includes the title only with
`amp.api:threads.contents:read`. Threads outside the configured workspace return
404 and show no title. ID tokens cannot authorize data reads. Sessions issued
before these scopes were added fall back to IDs until the user signs in again.
Test real consent, refresh issuance and project reads before rollout;
signed local fixtures do not establish those live provider behaviors.

The user menu displays the Amp profile name and HTTPS picture URL from verified
OIDC claims or subject-matched UserInfo. These display-only fields are stored in
the signed browser cookie and refreshed at login; they never authorize access.
Existing sessions show a generic identity until the next sign-in. Missing photos
use a generic avatar. The browser loads photos directly without a referrer.
Audit views also display this profile's name for exact matches to the current
account's Amp user ID. Original actor IDs remain visible,
including in live updates. Unknown actors and system events are not attributed
to the signed-in user; no workspace-member directory access is requested.

Accounts share process, disk, hostname and the session-cookie boundary, not
catalogues, credentials, workers, approvals or history. Workload
discovery/JWKS are shared but exact user authorization remains account-specific.
Removing Amp workspace membership prevents future browser logins; existing
gateway sessions last up to 12 hours and workload access is not automatically
deprovisioned. Revoke standing authority and provider credentials deliberately.
Sign-out clears only the browser cookie, not copied cookies or stored OAuth
credentials. Multiple replicas remain unsupported.

## Verification and limits

Per-account operation and agent policy-proposal admission is bounded by 10,000 retained
operations, 50,000 audit events, and 64 MiB of encrypted operation payload plus
audit text-field bytes. There is also a limit of 16 pending, ready or running
operations. Requests beyond these limits return an MCP tool error and persist
neither a new intent nor a rejection event. Denied and expired history still
counts; repeated use of an existing request ID keeps its original result.

Existing approvals, proposal decisions, claims, outcomes, token rotation and
restart recovery remain available at capacity. Completion can take retained
usage above the admission thresholds, so these are not physical database or
filesystem size limits. SQLite overhead, standing grants, credentials/catalogues
and derived metadata also consume space; monitor the volume and leave room for outcomes.
Non-public configured upstreams do not have a universal response-size cap.

History is not automatically deleted. Do not delete operation IDs to free space:
doing so can allow a replay to dispatch again. Retention with permanent replay
protection remains separate work. At a retained-history limit, new work stays
paused; raising the current limits requires a reviewed code change and sufficient
volume headroom. Over-capacity ledgers can still be opened and inspected after an
upgrade.

`mise run check` checks formatting, runs the Go suite with the race detector, and
runs `go vet`. Tests cover the MCP protocol, argument substitution, stale approvals,
concurrent approval/claim, unknown outcomes, restart recovery, ciphertext integrity,
OIDC claim rejection/PKCE/state replay, OAuth refresh rotation and CSRF.

Deferred: shared team connections, per-agent identities and delegation chains, verified model
attestation, semantic/Jev discovery, batch calls, stdio/legacy-SSE upstreams,
provider-specific account introspection, signed audit exports, retention and key
rotation, policy expressions and production deployment hardening. Keep each account
owner-only and low-volume; public ingress is not a claim of production certification.

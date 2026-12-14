package gateway

import (
	"html/template"

	"ampcode.com/lox/amp-mcp-gateway/internal/webui"
)

var page = template.Must(template.New("page").Funcs(auditTemplateFuncs).Funcs(reviewTemplateFuncs).Parse(webui.UserMenu + auditHTML + reviewsHTML + javascriptHTML + relayHTML + iphoneHTML + `{{define "suggestion"}}{{if .Suggestion.Policy}}
<details class="policy-suggestion" name="policy-explanation"><summary aria-label="Why {{if .Suggestion.Model}}Jev suggested{{else}}we recommend{{end}} {{if eq .Suggestion.Policy "allow"}}Allow{{else}}approval{{end}} for {{.Tool.Name}}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10v1"/></svg></summary><div class="suggestion-popover"><strong>{{if .Suggestion.Model}}Jev suggested {{if eq .Suggestion.Policy "allow"}}Allow{{else}}Require approval{{end}}{{else}}Approval fallback: we recommend Require approval{{end}}</strong><p>{{.Suggestion.Reason}}</p>{{if .Suggestion.Model}}<p class="help">Based on tool metadata, not a safety guarantee.<br>Model: {{.Suggestion.Model}}</p>{{end}}</div></details>
{{end}}{{end}}
{{define "health"}}{{if .}}
<details class="health-details"><summary><span class="badge {{if or (eq .Status "Healthy") (eq .Status "Connected")}}succeeded{{else}}pending{{end}}">{{.Status}}</span><span class="visually-hidden"> · Connection diagnostics</span></summary>
{{if or (eq .Status "Healthy") (eq .Status "Not tested")}}<p class="help">{{.Detail}}</p>{{end}}{{if .Refresh}}<p class="help">{{.Refresh}}</p>{{end}}
<div class="health-times">{{if not .CheckedAt.IsZero}}<p>Last tested: {{.CheckedAt.Format "02 Jan 2006 15:04:05 UTC"}}</p>{{end}}
{{if not .RefreshedAt.IsZero}}<p>Last refreshed: {{.RefreshedAt.Format "02 Jan 2006 15:04:05 UTC"}}</p>{{end}}
{{if not .ExpiresAt.IsZero}}<p>Access expires: {{.ExpiresAt.Format "02 Jan 2006 15:04:05 UTC"}}</p>{{end}}
{{if not .RetryAt.IsZero}}<p>Retry after: {{.RetryAt.Format "02 Jan 2006 15:04:05 UTC"}}</p>{{end}}</div></details>
{{if and (ne .Status "Healthy") (ne .Status "Not tested")}}<p class="help health-warning">{{.Detail}}</p>{{end}}{{end}}{{end}}
{{define "connection-summary"}}<p id="connection-summary" class="connection-summary"{{if .OOB}} hx-swap-oob="true"{{end}}>{{.Total}} connection{{if ne .Total 1}}s{{end}}{{if .Attention}} · <strong>{{.Attention}} need{{if eq .Attention 1}}s{{end}} attention</strong>{{end}}{{if .Untested}} · {{.Untested}} not tested{{end}}</p>{{end}}
{{define "connection-row"}}<tr id="connection-{{.ID}}" class="connection-row{{if .Attention}} attention{{end}}" data-filter="{{.ID}} {{.Account}} {{.Auth}}">
<td><div class="connection-identity"><a class="connection-name" href="/connections/{{.ID}}/tools">{{.ID}}</a><span class="chip">{{.Auth}}</span>{{if .Private}}<span class="chip">Private threads</span>{{end}}{{if .Disabled}}<span class="chip">Disabled</span>{{end}}</div>{{if .Account}}<span class="sub">{{.Account}}</span>{{end}}</td>
<td><div class="connection-health" role="status">{{with .Health}}<span class="badge {{if or (eq .Status "Healthy") (eq .Status "Connected")}}succeeded{{else if $.Attention}}pending{{else}}neutral{{end}}">{{.Status}}</span>{{if and (eq .Status "Healthy") (not .CheckedAt.IsZero)}}<p class="help">Tested <time datetime="{{.CheckedAt.UTC.Format "2006-01-02T15:04:05Z07:00"}}" title="{{.CheckedAt.UTC.Format "02 Jan 2006 15:04 UTC"}}">{{ago .CheckedAt}}</time></p>{{else if ne .Status "Not tested"}}<p class="help">{{.Detail}}{{if $.Fix}} <a class="connection-fix" href="/connections/{{$.ID}}/settings">{{$.Fix}} →</a>{{end}}</p>{{end}}{{end}}</div><p class="help test-error" role="alert" hidden></p></td>
<td>{{if .Tools}}{{.Tools}} tool{{if ne .Tools 1}}s{{end}}<span class="sub">{{.Policies}}</span>{{else}}<span class="sub">No tools saved</span>{{if not .Disabled}}<a class="connection-fix" href="/connections/{{.ID}}/tools">Finish setup →</a>{{end}}{{end}}</td>
<td>{{if .LastCall}}<time datetime="{{.LastCallAt.UTC.Format "2006-01-02T15:04:05Z07:00"}}" title="{{.LastCallAt.UTC.Format "02 Jan 2006 15:04 UTC"}}">{{ago .LastCallAt}}</time><span class="sub call-{{.LastCall}}">{{if eq .LastCall "succeeded"}}Succeeded{{else if eq .LastCall "failed"}}Tool returned an error{{else}}Outcome unknown{{end}}</span>{{else}}<span class="sub">No recent calls</span>{{end}}</td>
<td><form class="connection-test" method="post" action="/connections/{{.ID}}/test"><button class="icon-button" hx-post="/connections/{{.ID}}/test" hx-target="#connection-{{.ID}}" hx-swap="outerHTML" hx-headers='{"Accept":"text/vnd.gateway.connection-row+html"}' hx-disabled-elt="this" hx-sync="this:drop" aria-label="Test {{.ID}} connection" title="Test connection"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 0 0-14.9-3.5M4 5v3h3M4 13a8 8 0 0 0 14.9 3.5M20 19v-3h-3"/></svg></button></form></td></tr>{{end}}
{{define "connection-health"}}<section class="connection-status" aria-label="Connection health">
<div id="health-{{.ID}}" class="connection-health" role="status">{{template "health" .Health}}</div>
<form class="connection-test {{if .ReviewOAuth}}oauth-connect{{else}}actions{{end}}" method="post" action="/connections/{{.ID}}/test">{{if .ReviewOAuth}}<div class="oauth-review"><h2>OAuth</h2><dl><dt>Authorization endpoint</dt><dd>{{.AuthURL}}</dd><dt>Token endpoint</dt><dd>{{.TokenURL}}</dd><dt>Requested scopes</dt><dd><code>{{.Scopes}}</code></dd></dl><label><input type="checkbox" name="reviewed_endpoints" value="true" required> I reviewed both OAuth endpoints.</label><p class="help">Confirm that both endpoints belong to the provider. No code, PKCE verifier or client secret is sent until you connect.</p></div><div class="actions">{{end}}<button hx-post="/connections/{{.ID}}/test" hx-target="#health-{{.ID}}" hx-headers='{"Accept":"text/vnd.gateway.health+html"}' hx-disabled-elt="this" hx-sync="closest section:drop" formnovalidate>Test connection</button>
{{if .ReviewOAuth}}<button class="primary" formaction="/connections/{{.ID}}/connect">{{if and .Health (eq .Health.Status "Not connected")}}Connect OAuth{{else}}Reconnect OAuth{{end}}</button></div>{{end}}</form>
<p class="help test-error" role="alert" hidden></p></section>{{end}}
{{define "trust-covers"}}{{if .}}<span class="trust-covers">+{{.}}</span>{{end}}{{end}}
{{define "operation-status"}}{{with .Operation}}<div id="operation-live" role="status" {{if or (eq .Status "ready") (eq .Status "running")}}data-live hx-get="/operations/{{.ID}}" hx-trigger="live-update from:body queue:last" hx-swap="outerHTML"{{end}}>
<span class="badge {{.Status}}">{{.Status}}</span>
{{if or (eq .Status "ready") (eq .Status "running")}}{{if .ApprovalScope}}<p class="success">Authorised by the standing approval for this {{.ApprovalScope}}.</p>{{end}}<p class="sub">Execution status updates automatically.</p><a class="button" href="/operations/{{.ID}}">Refresh status</a>
{{else if eq .Status "unknown"}}<p class="note">The outcome is unknown. Check the upstream service before trying again. This call will not be retried automatically.</p>
{{else if eq .Status "denied"}}<p class="sub">This request was denied and was not executed.</p>
{{else if eq .Status "expired"}}<p class="sub">This request expired and was not executed.</p>{{end}}
{{if .Result}}<div class="card result"><h2>{{if eq .Status "failed"}}Error response{{else}}Result{{end}}</h2>{{range $.ResultBlocks}}<pre>{{.}}</pre>{{end}}<details><summary>{{if eq .Status "unknown"}}Stored response{{else}}Raw MCP response{{end}}</summary><pre>{{$.RawResult}}</pre></details></div>{{end}}
{{if $.HTTPAttempts}}<details class="card"><summary>HTTP attempts</summary><p class="help">Ordered dispatch journal. A missing response is uncertain, not permission to retry. Authentication headers are not recorded.</p><pre>{{$.HTTPAttempts}}</pre></details>{{end}}
{{if $.Next}}<p><a class="button" href="/operations/{{$.Next}}">Review next request →</a></p>{{end}}
{{template "operation-history" $}}
</div>{{end}}{{end}}
{{define "operation-history"}}<details id="operation-history" class="card"><summary id="operation-history-summary">Request history</summary><div class="scroll"><table><thead><tr><th>Sequence</th><th>Transition</th><th>Actor</th></tr></thead><tbody>{{range .Events}}<tr><td>{{.Sequence}}</td><td>{{.Kind}}</td><td>{{with index $.ActorNames .Actor}}<strong>{{.}}</strong><br>{{end}}{{.Actor}}</td></tr>{{else}}<tr><td colspan="3">No events yet.</td></tr>{{end}}</tbody></table></div></details>{{end}}
<!doctype html>
<html lang="en" class="dashboard"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="htmx-config" content='{"historyCacheSize":0,"allowEval":false,"allowScriptTags":false,"selfRequestsOnly":true,"timeout":30000}'><script src="/assets/htmx-2.0.8.min.js" defer></script><script src="/assets/notifications.js" defer></script><script src="/assets/live.js" defer></script><title>Amp MCP Gateway · {{if .Operation}}Request review{{else if or (and .Connection (not .DevicePage)) .AddConnection .PolicyProposal (eq .Section "connections")}}Connections{{else if .SecretsPage}}Secrets{{else if or .FlyIntegration (eq .Section "integrations")}}Integrations{{else if eq .Section "audit"}}Audit{{else if eq .Section "account"}}Account{{else}}Approvals{{end}}</title><link rel="stylesheet" href="/assets/ui.css"></head><body><a class="skip" href="#main">Skip to content</a><header class="topbar"><a class="brand" href="/approvals"><span class="brand-mark" aria-hidden="true"></span>Amp MCP Gateway</a>
<button id="notification-menu" class="notification-trigger" type="button" popovertarget="notification-panel" aria-label="Approval notifications" title="Approval notifications" hidden><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4M12 2V1"/></svg></button>
<section id="notification-panel" class="notification-panel" popover role="dialog" aria-labelledby="notification-heading" tabindex="-1" autofocus><h2 id="notification-heading">Approval notifications</h2><p id="notification-status" class="help" role="status"></p><button id="approval-notifications" type="button" aria-pressed="false" aria-describedby="notification-status">Enable notifications</button><p class="help notification-error" role="alert" hidden></p></section>
{{template "user-menu" .}}</header>
<div class="shell"><aside class="sidebar"><nav aria-label="Main navigation"><a href="/approvals" {{if or (and .Operation (eq .Operation.Status "pending")) (eq .Section "approvals") (eq .Section "approval-grants")}}aria-current="page"{{end}}><span class="nav-symbol" aria-hidden="true"></span>Approvals</a><a href="/connections" {{if or (and .Connection (not .DevicePage)) .AddConnection .PolicyProposal (eq .Section "connections")}}aria-current="page"{{end}}><span class="nav-symbol" aria-hidden="true"></span>Connections</a><a href="/secrets" {{if .SecretsPage}}aria-current="page"{{end}}><span class="nav-symbol" aria-hidden="true"></span>Secrets</a><a href="/integrations" {{if or .FlyIntegration (eq .Section "integrations")}}aria-current="page"{{end}}><span class="nav-symbol" aria-hidden="true"></span>Integrations</a><a href="/audit" {{if or (eq .Section "audit") (and .Operation (ne .Operation.Status "pending"))}}aria-current="page"{{end}}><span class="nav-symbol" aria-hidden="true"></span>Audit</a></nav>
<div id="notification-feed" hidden hx-get="/notifications" hx-trigger="approval-update queue:last"></div>
</aside><main id="main">
{{if .ReviewsPage}}{{template "reviews" .}}
{{else if .IPhonePage}}{{template "iphone" .}}
{{else if .FlyIntegration}}
<div class="setup"><a href="/integrations">← Integrations</a><div class="heading"><div><h1>Fly.io</h1><p class="sub">Issue short-lived, scoped credentials for flyctl without exposing the stored parent token.</p></div>{{if .Configured}}<span class="badge succeeded">Connected</span>{{end}}</div>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}{{if .Saved}}<p class="success" role="status">Fly.io integration saved. The governed tool is available to agents now.</p>{{end}}
<form method="post" action="/integrations/fly" autocomplete="off"><div class="card">
<div class="field"><label for="fly-account">Account label</label><input id="fly-account" name="account" value="{{.Account}}" maxlength="200" placeholder="Production app"><small>Shown during approval. This label is not verified by Fly.io.</small></div>
<div class="field"><label for="fly-token">Scoped access token</label><input id="fly-token" name="token" type="password" autocomplete="new-password" {{if not .Configured}}required{{end}}><small>{{if .Configured}}Leave blank to keep the stored token. Enter a replacement to rotate it.{{else}}Stored encrypted and never shown again. Use the narrowest Fly token that supports the work.{{end}}</small></div>
<div class="field"><label for="fly-policy">Permission for token requests</label><select id="fly-policy" name="policy"><option value="deny" {{if eq .Policy "deny"}}selected{{end}}>Block</option><option value="require_approval" {{if eq .Policy "require_approval"}}selected{{end}}>Require approval</option><option value="allow" {{if eq .Policy "allow"}}selected{{end}}>Allow</option></select><small>Approved requests return a one-time redemption URL. Redeemed tokens retain the parent scope and expire after at most 15 minutes.</small></div>
<details><summary>Create a scoped Fly.io token</summary><p class="help">For one app, run:</p><pre>fly tokens create deploy -a APP --name amp-mcp-gateway --expiry 720h</pre><p class="help">Use an organization token only when the orb genuinely needs authority across apps. Revoking the parent token invalidates every derived token.</p></details>
</div><p class="note">The gateway audits the request, approval and one-time redemption. Fly.io calls made afterward are not individually visible to the gateway.</p><div class="actions"><button class="primary">{{if .Configured}}Save changes{{else}}Connect Fly.io{{end}}</button><a class="button" href="/integrations">Cancel</a></div></form>
{{if .Configured}}<form class="danger-zone" method="post" action="/integrations/fly/remove"><button class="danger">Disconnect Fly.io</button></form>{{end}}</div>
{{else if .SecretsPage}}
<div class="setup"><div class="heading"><div><h1>Secrets</h1><p class="sub">Store values centrally and grant individual Amp threads or projects access through approvals.</p></div></div>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}{{if .Saved}}<p class="success" role="status">Secret saved. Its governed access tool is available to agents now.</p>{{end}}
{{if .Secrets}}<section class="card"><h2>Stored secrets</h2><div class="secret-list">{{range .Secrets}}<div class="secret-row"><div><strong>{{.Name}}</strong><p class="sub"><code>{{.ID}}.request_secret</code> · {{if eq .Policy "allow"}}Allow{{else if eq .Policy "deny"}}Block{{else}}Require approval{{end}}</p></div><form method="post" action="/secrets/{{.ID}}/remove"><button class="danger">Remove<span class="visually-hidden"> {{.Name}}</span></button></form></div>{{end}}</div></section>{{end}}
<form id="secret-form" method="post" action="/secrets" autocomplete="off"><div class="card"><h2>Add or update a secret</h2>
<div class="field"><label for="secret-id">Secret ID</label><input id="secret-id" name="id" value="{{.Values.ID}}" placeholder="github_token" pattern="[a-zA-Z0-9_-]{1,60}" maxlength="60" required><small>Used in the tool ID, such as <code>github_token.request_secret</code>. Reuse an ID to update it.</small></div>
<div class="field"><label for="secret-name">Display name</label><input id="secret-name" name="name" value="{{.Values.Name}}" placeholder="GitHub deployment token" maxlength="200" required><small>Visible to agents and on approval pages. Never put the secret value in this label.</small></div>
<div class="field"><label for="secret-value">Secret value</label><textarea id="secret-value" maxlength="65536" autocomplete="new-password" placeholder="Paste the secret value"></textarea><small>Stored encrypted and never shown again. Leave blank only when updating an existing ID to keep its current value.</small></div>
<div class="field"><label for="secret-policy">Permission for access requests</label><select id="secret-policy" name="policy"><option value="require_approval" {{if or (not .Values.Policy) (eq .Values.Policy "require_approval")}}selected{{end}}>Require approval</option><option value="deny" {{if eq .Values.Policy "deny"}}selected{{end}}>Block</option><option value="allow" {{if eq .Values.Policy "allow"}}selected{{end}}>Allow</option></select><small>Require approval lets you approve once or remember access for the requesting thread or project.</small></div>
</div><p class="note">Approved calls return a five-minute, single-use URL bound to the requesting Amp identity. The secret itself never appears in MCP results or audit pages.</p><div class="actions"><button class="primary">Save secret</button><a class="button" href="/secrets">Cancel</a></div></form></div><script>
document.getElementById('secret-form').addEventListener('submit', event => {
  const value = document.getElementById('secret-value');
  const bytes = new TextEncoder().encode(value.value);
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 32768) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
  }
  const encoded = document.createElement('input');
  encoded.type = 'hidden';
  encoded.name = 'value_base64';
  encoded.value = btoa(binary);
  event.currentTarget.append(encoded);
});
</script>
{{else if .JavaScriptPage}}{{template "javascript" .}}
{{else if .DevicesPage}}{{template "relay-devices" .}}
{{else if .DevicePage}}{{template "relay-device" .}}
{{else if .JavaScriptUpload}}
<div class="setup"><a href="{{if .Installation}}/integrations/javascript/{{.Installation.ID}}{{else}}/integrations/javascript{{end}}">← JavaScript integrations</a><h1>{{if .Installation}}Replace JavaScript bundle{{else}}Upload JavaScript bundle{{end}}</h1>
<p class="sub">Upload one JSON bundle, then review its tools and HTTP permissions in Connections.</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form method="post" enctype="multipart/form-data" autocomplete="off" action="{{if .Installation}}/integrations/javascript/{{.Installation.ID}}{{else}}/integrations/javascript{{end}}"><div class="card">
{{if .Installation}}<p>Replacing <strong>{{.Installation.ID}}</strong>. The bundle must use the same ID.</p><input type="hidden" name="revision" value="{{.Installation.Artifact}}">{{end}}
<div class="field"><label for="js-bundle">JSON bundle</label><input id="js-bundle" name="bundle" type="file" accept="application/json,.json" required><small>Up to 1 MiB. Contains ID, optional Account label, Origin, optional Auth, Source and Tools. No file paths, credentials or policy settings.</small></div>
<div class="field"><label for="js-secret">Stored secret</label><select id="js-secret" name="secret_ref"><option value="">{{if .Installation}}Keep current credential, or enter a separate one below{{else}}Select a secret, or enter a separate credential below{{end}}</option>{{range .Secrets}}<option value="{{.ID}}" {{if and $.Installation (eq $.Installation.SecretRef .ID)}}selected{{end}}>{{.Name}} ({{.ID}})</option>{{end}}</select><small><a href="/secrets">Manage secrets</a>. Only this owner’s secrets are listed; their values are never displayed.</small></div>
<p class="note">Selecting a secret authorizes this adapter to use it for the HTTP capabilities you review next, not to retrieve its value. Tool permissions govern calls. A denied, disabled or deleted secret blocks use; secret changes require a fresh tool review. Private-secret thread restrictions also apply.</p>
<div class="field"><label for="js-token">Separate bearer token or API key <small>(optional)</small></label><input id="js-token" name="token" type="password" autocomplete="new-password" maxlength="16384"><small>Use only when no stored secret is selected. {{if .Installation}}Leave both fields blank to keep the existing credential. {{end}}The HTTP broker injects the credential using Bearer auth or the bundle’s Auth setting; JavaScript never receives it.</small></div>
<details><summary>Bundle format</summary><pre>{
  "ID": "my_api",
  "Account": "Personal account",
  "Origin": "https://api.example.com",
  "Source": "export async function list(args, ctx) { const r = await ctx.http.request({method: 'GET', path: '/items'}); if (r.status !== 200) throw new Error('API error'); return r.body; }",
  "Tools": [{
    "Name": "list", "Handler": "list", "Description": "List items",
    "InputSchema": {"type": "object", "additionalProperties": false},
    "OutputSchema": {"type": "object"},
    "HTTP": [{"Method": "GET", "Path": "/items"}]
  }]
}</pre></details></div>
<p class="note">Uploading does not execute code or call the API. {{if .Installation}}Replacement pauses the old tools until you refresh tools and save a new review.{{else}}No tools are available until you refresh tools and save a review. New tools require approval by default.{{end}} Saving cancels queued requests and standing approvals; running calls must finish first.</p>
<div class="actions"><button class="primary">{{if .Installation}}Replace bundle{{else}}Upload bundle{{end}}</button><a class="button" href="{{if .Installation}}/integrations/javascript/{{.Installation.ID}}{{else}}/integrations/javascript{{end}}">Cancel</a></div></form></div>
{{else if .IntegrationProposal}}
<div class="permissions"><a href="/integrations/javascript">← JavaScript integrations</a><h1>Review integration proposal</h1>
<p class="note">An agent proposed this JavaScript integration. Nothing has been installed or executed. Review the destination, credential binding, HTTP grants and source before installing.</p>
{{with .IntegrationDraft}}<p>Verified Amp user: <code>{{.Identity.UserID}}</code><br>Thread: <a href="https://ampcode.com/threads/{{.Identity.ThreadID}}">{{.Identity.ThreadID}}</a></p>
<p class="help">Expires {{.Expires.UTC.Format "02 Jan 15:04 UTC"}}. Any catalogue change invalidates this proposal. A restart also discards it.</p>
<section class="card"><h2>{{if .Replace}}Replace{{else}}Install{{end}} {{.Bundle.ID}}</h2><dl><dt>Account label (unverified)</dt><dd>{{.Bundle.Account}}</dd><dt>API origin</dt><dd><code>{{.Bundle.Origin}}</code></dd><dt>Stored secret</dt><dd>{{$.SecretName}} (<code>{{.SecretRef}}</code>)</dd><dt>Broker injection</dt><dd>{{if .Bundle.Auth}}{{if .Bundle.Auth.Form}}Form field <code>{{.Bundle.Auth.Form}}</code>{{else}}Header <code>{{.Bundle.Auth.Header}}</code>{{end}}{{else}}Authorization: Bearer{{end}}</dd></dl>
<p class="help">This delegates secret use only through the capabilities reviewed below, not raw-secret access. JavaScript never receives the credential. Tool permissions govern calls.</p>{{if $.SecretPrivate}}<p class="note">The stored secret restricts this integration to private solo threads.</p>{{end}}
{{if .Replace}}<p class="note">This replaces the current owner-managed bundle and credential binding. Its tools pause until you refresh tools and save a fresh review, even for identical source.</p>{{end}}</section>
<section class="card"><h2>Tools, schemas &amp; HTTP grants</h2><p class="help">Exact method/path pairs and pinned Params define the HTTP authority. Other parameters and bodies remain adapter-controlled. Provider descriptions are not safety classifications.</p><pre>{{$.Manifest}}</pre></section>
<section class="card"><h2>JavaScript source</h2><pre>{{.Bundle.Source}}</pre></section>{{end}}
<p class="note">Installing does not execute code or call the API. Tools remain unavailable until you refresh tools and save Tools &amp; permissions. Installing cancels queued requests and standing approvals; running operations must finish first.</p>
<div class="actions"><form method="post" action="/integration-proposals/{{.Ticket}}/install"><button class="primary">{{if .IntegrationDraft.Replace}}Replace integration{{else}}Install integration{{end}}</button></form><form method="post" action="/integration-proposals/{{.Ticket}}/discard"><button>Discard proposal</button></form></div></div>
{{else if .AddConnection}}
<div class="setup"><a href="/connections">← Connections</a>
<h1>Add MCP server</h1>
<p class="sub">Paste a URL to check the server automatically. Review its settings, then choose tools.</p>
<form method="post" action="/connections/detect" id="detect"><div class="card">
<div class="field"><label for="connection-url">MCP server URL</label><input id="connection-url" type="url" name="url" value="{{.Values.url}}" placeholder="https://mcp.example.com/mcp" maxlength="2048" required {{if .Settings}}readonly{{end}}><small>Use a public HTTPS endpoint for Streamable HTTP. Leave credentials out of the URL.</small></div>
<noscript><button class="primary" {{if .Settings}}name="edit"{{end}}>{{if .Settings}}Edit URL{{else}}Detect settings{{end}}</button></noscript>
<div role="status" id="detect-status"></div>
</div></form>
{{if .DemoServer}}<p class="help">Demo only. Use a disposable server, never a real account.</p><form id="samples" {{if .Settings}}hidden{{end}} method="post" action="/connections/detect" class="actions"><button name="url" value="{{.DemoServer}}">Try public sample</button>{{with .DemoOAuth}}<button name="url" value="{{.URL}}">Try OAuth sample</button>{{end}}</form>{{end}}
<div id="detected-settings">
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
{{if .Settings}}
<form method="post" action="/connections" autocomplete="off"><input type="hidden" name="url" value="{{.Values.url}}"><div class="card">
<div class="field"><label for="connection-id">Connection name</label><input id="connection-id" name="id" value="{{.Values.id}}" pattern="[a-zA-Z0-9_\-]{1,60}" maxlength="60" required><small>Used in tool IDs and the OAuth callback. Use letters, numbers, dashes or underscores.</small></div>
<details {{if .Values.account}}open{{end}}><summary>Account label (optional)</summary>
<div class="field"><label for="connection-account">Account label <small>(optional)</small></label><input id="connection-account" name="account" value="{{.Values.account}}" maxlength="200" placeholder="Work account"><small>Helps distinguish accounts on approval requests. This label isn’t verified.</small></div></details>
<div class="field"><label for="connection-auth">Authentication</label><select id="connection-auth" name="auth" required>{{if not .Values.auth}}<option value="">Choose a method</option>{{end}}<option value="oauth" {{if eq .Values.auth "oauth"}}selected{{end}}>OAuth — sign in with the provider</option><option value="bearer" {{if eq .Values.auth "bearer"}}selected{{end}}>Bearer token</option><option value="none" {{if eq .Values.auth "none"}}selected{{end}}>None — public server</option></select>
{{if not .Error}}<small>{{if eq .Values.auth "none"}}Public tools available without signing in.{{else if eq .Values.auth "oauth"}}OAuth available. Review access before signing in.{{else if .Values.auth}}The server requested a bearer token.{{else}}Couldn’t confirm authentication. Check the URL or choose a method manually.{{end}}</small>{{end}}</div>
<div class="bearer-fields field"><label for="connection-token">Bearer token</label><input id="connection-token" name="token" type="password" autocomplete="new-password"><small>Stored encrypted. Never shown again.</small></div>
{{if and .DemoOAuth (eq .Values.url .DemoOAuth.URL)}}<p class="help oauth-fields">This sample signs in with a disposable notes account.</p>{{else}}
<div class="oauth-fields"><p class="help">The gateway will try to register a client. You’ll review the endpoints and scopes next.</p><details {{if .ExistingOAuthClientRequired}}open{{end}}><summary>Use an existing OAuth client</summary><div class="field"><label for="client-id">Client ID</label><input id="client-id" name="client_id" value="{{.Values.client_id}}" maxlength="1024"></div><div class="field"><label for="client-secret">Client secret <small>(if required)</small></label><input id="client-secret" name="client_secret" type="password" autocomplete="new-password"></div><p class="help endpoint">Register this callback with the provider:<br><code>{{.BaseURL}}/connections/{{if .Values.id}}{{.Values.id}}{{else}}CONNECTION-NAME{{end}}/callback</code></p></details></div>{{end}}
{{if .JevAvailable}}<label class="direct-review"><input type="checkbox" name="use_jev"> Send tool names, descriptions and schemas to TypeSafe for Jev suggestions on first review</label>{{end}}
</div><p class="note">Tools stay off until you save permissions. Adding a connection cancels queued requests. Wait for running calls to finish.</p>
<div class="actions"><button class="primary" name="review">Continue</button><button class="direct-review">Add without fetching</button><a class="button" href="/connections">Cancel</a></div></form>
{{end}}</div>
<script>
(() => {
 const form = document.getElementById('detect');
 const url = form.elements.url;
 const status = document.getElementById('detect-status');
 const settings = document.getElementById('detected-settings');
 const samples = document.getElementById('samples');
 url.readOnly = false;
 let timer, request;
 async function check() {
  const endpoint = url.validity.valid && new URL(url.value);
  if (!endpoint || !(endpoint.hostname.includes('.') || endpoint.hostname.startsWith('['))) {
   status.textContent = 'Enter a complete server URL, including https://';
   return;
  }
  if (endpoint.username || endpoint.password || endpoint.hash) {
   status.textContent = 'Remove credentials and fragments from the server URL.';
   return;
  }
  const controller = new AbortController();
  request = controller;
  status.textContent = 'Checking server…';
  try {
   const response = await fetch(form.action, {method: 'POST', body: new URLSearchParams(new FormData(form)), signal: controller.signal});
   const page = new DOMParser().parseFromString(await response.text(), 'text/html');
   if (controller.signal.aborted) return;
   const result = page.getElementById('detected-settings');
   if (!result) throw new Error('No settings');
   settings.replaceChildren(...result.childNodes);
   status.textContent = '';
  } catch {
   if (!controller.signal.aborted) status.textContent = 'Couldn’t reach the gateway. Press Enter to retry or reload to sign in.';
  }
 }
 function changed(immediate) {
  clearTimeout(timer);
  request?.abort();
  settings.replaceChildren();
  status.textContent = '';
  if (samples) samples.hidden = !!url.value;
  if (!url.value) return;
  if (immediate) check();
  else timer = setTimeout(check, 600);
 }
 url.addEventListener('input', event => changed(event.inputType === 'insertFromPaste'));
 form.addEventListener('submit', event => {
  event.preventDefault();
  if (!settings.querySelector('form')) changed(true);
 });
 samples?.addEventListener('submit', event => {
  event.preventDefault();
  url.value = event.submitter.value;
  changed(true);
 });
 settings.addEventListener('input', event => {
  const callback = settings.querySelector('.oauth-fields code');
  if (event.target.id === 'connection-id' && callback) {
   callback.textContent = {{.BaseURL}} + '/connections/' + (event.target.value || 'CONNECTION-NAME') + '/callback';
  }
 });
})();
</script>
</div>
{{else if .PolicyProposal}}
<div class="permissions"><a href="/connections">← Connections</a><h1>Review policy proposal</h1>
<p class="note">An agent proposed these changes. Nothing has been applied. Only you can apply or discard this entire batch. Tool names are not safety classifications.</p>
{{if .Proposal.Identity.UserID}}<p>Verified Amp user: <code>{{.Proposal.Identity.UserID}}</code>{{if .Proposal.Identity.WorkspaceID}}<br>Workspace: <code>{{.Proposal.Identity.WorkspaceID}}</code>{{end}}{{if .Proposal.Identity.ProjectID}}<br>Project: {{with $.AmpNames.Project .Proposal.Identity.ProjectID}}<strong>{{.}}</strong> {{end}}<code>{{.Proposal.Identity.ProjectID}}</code>{{end}}<br>Thread: {{with $.AmpNames.Thread .Proposal.Identity.ThreadID}}<strong>{{.}}</strong> {{end}}<a href="https://ampcode.com/threads/{{.Proposal.Identity.ThreadID}}">{{.Proposal.Identity.ThreadID}}</a></p>{{else}}<p>Authenticated bearer agent. No verified Amp user, workspace, project or thread identity.</p>{{end}}
<p class="help">Expires {{.Proposal.Expires.UTC.Format "02 Jan 15:04 UTC"}}. Any catalogue change invalidates this proposal. A restart also discards it.</p>
{{range .Connections}}<section class="card"><h2>{{.ID}}</h2><p>Thread access: <strong>{{if .BeforePrivate}}Private solo threads only{{else}}Any owner thread{{end}} → {{if .AfterPrivate}}Private solo threads only{{else}}Any owner thread{{end}}</strong></p><p>Connection default: <strong>{{.Before}} → {{.After}}</strong></p>
{{if .InheritedPrivate}}<p class="note">The stored secret requires private solo threads regardless of this connection's thread setting.</p>{{end}}
<p class="help">All saved tools shown below. Unspecified exceptions are preserved. “Use default” follows the connection default, including future tools.</p>
<div class="scroll"><table><thead><tr><th>Tool</th><th>Exception before → after</th><th>Effective before → after</th></tr></thead><tbody>
{{range .Rows}}<tr><td><code>{{.ID}}</code></td><td>{{.Before}} → {{.After}}</td><td><strong>{{.BeforeEffective}} → {{.AfterEffective}}</strong>{{if and (eq .Before .After) (eq .BeforeEffective .AfterEffective)}} <small>(unchanged)</small>{{end}}</td></tr>{{end}}
</tbody></table></div></section>{{end}}
<p class="help">Applying cancels queued requests. Running calls must finish first. This applies the stored proposal, not editable form values.</p>
<div class="actions"><form method="post" action="/policy-proposals/{{.Ticket}}/apply"><button class="primary">Apply proposed changes</button></form><form method="post" action="/policy-proposals/{{.Ticket}}/discard"><button>Discard proposal</button></form></div></div>
{{else if .ConnectionSettings}}
<div class="permissions"><a href="/connections">← Connections</a><div class="connection-heading"><h1>{{.Connection.ID}}</h1></div><p class="sub">{{.Connection.Account}} · configured account label</p>
<nav class="tabs" aria-label="Connection pages"><a href="/connections/{{.Connection.ID}}/tools">Tools &amp; permissions</a><a href="/connections/{{.Connection.ID}}/settings" aria-current="page">Settings</a></nav>
{{if .Connection.Relay}}<section class="card"><h2>Local device</h2><p class="help">A paired device on your own computer serves this connection's tools.</p><a class="button" href="/integrations/devices/{{.Connection.ID}}">Manage device →</a></section>{{template "connection-health" .Connection}}{{else}}<section class="card"><h2>Connection settings</h2><dl><dt>Server URL</dt><dd>{{.Connection.URL}}</dd><dt>Account label</dt><dd>{{.Connection.Account}}</dd></dl>
{{template "connection-health" .Connection}}<p class="help">Credentials are never displayed. Testing or reconnecting does not change tool permissions.</p></section>{{end}}
{{if .Connection.ManagedJavaScript}}<section class="card"><h2>JavaScript bundle</h2><p class="help">Upload a replacement bundle to update source, HTTP grants or the credential binding. The existing tools pause until you save a fresh review.</p>{{if .Connection.SecretRef}}<p>Stored secret: <code>{{.Connection.SecretRef}}</code> · <a href="/secrets">Manage secrets</a></p>{{end}}<a class="button" href="/integrations/javascript/{{.Connection.ID}}">Manage integration</a></section>{{end}}
<section class="card" aria-labelledby="access-heading"><h2 id="access-heading">Agent access {{if .Connection.Disabled}}<span class="badge neutral">Disabled</span>{{end}}</h2>
{{if .Connection.Disabled}}<p class="help">Agents can't find or call this connection's tools. Credentials and saved permissions are kept, and you can still test, reconnect or edit permissions. Enabling restores tool access but not standing approvals.</p><form method="post" action="/connections/{{.Connection.ID}}/enable"><button class="primary">Enable connection</button></form>
{{else}}<p class="help">Disabling hides this connection's tools from agents and keeps its credentials and permissions. It denies this connection's queued requests and revokes its standing approvals; other connections are unaffected. Running calls must finish first.</p><form method="post" action="/connections/{{.Connection.ID}}/disable"><button>Disable connection</button></form>{{end}}</section>
{{if and .Connection.JavaScript (not .Connection.ManagedJavaScript)}}<section class="card" aria-labelledby="remove-heading"><h2 id="remove-heading">Remove connection</h2><p class="help">The operator installs this JavaScript connection from gateway configuration, so it can only be removed there. Disable it to hide its tools from agents now.</p></section>{{else}}<section class="card" aria-labelledby="remove-heading"><h2 id="remove-heading">Remove connection</h2><p class="help">Deletes this connection, its saved tools and permissions, and its stored credentials. Its queued requests are denied and its standing approvals revoked. Audit history and past results are kept. To use the server again, add it and connect again.</p>
<form method="post" action="/connections/{{.Connection.ID}}/remove"><label class="flex items-center gap-2"><input type="checkbox" name="confirm" value="remove" required> I understand removal can't be undone.</label><div class="actions"><button class="danger">Remove connection</button></div></form></section>{{end}}</div>
{{else if .OAuthSetup}}
<div class="setup"><a href="/connections">← Connections</a>
{{with .Connection}}
{{if .ReviewOAuth}}
<h1 class="endpoint">Sign in to {{.ID}}</h1>
<p class="sub">Check where you’re signing in. You’ll choose which tools agents can use next.</p>
<form id="setup-signin" class="card oauth-review" method="post" action="/connections/{{.ID}}/connect">
<dl><dt>Requested access</dt><dd>{{if .Scopes}}<strong>{{.Scopes}}</strong>{{else}}No scopes specified{{end}}</dd>
<dt>Sign-in URL</dt><dd>{{.AuthURL}}</dd>
<dt>Token URL</dt><dd>{{.TokenURL}}</dd></dl>
<div class="actions"><button class="primary" name="reviewed_endpoints" value="true">Sign in</button><a class="button" href="/connections">Finish later</a></div></form>
<script>
document.getElementById('setup-signin').addEventListener('submit', () => {
 sessionStorage.setItem('setup-tools', location.pathname);
});
</script>
{{else}}
<h1 class="endpoint">Choose tools for {{.ID}}</h1>
<p class="sub" role="status" id="setup-status">You’re signed in. Agents have no access until you save permissions.</p>
<form id="setup-tools" method="post" action="/connections/{{.ID}}/discover"><button class="primary" name="skip_jev" value="true">Choose tools</button>
{{if $.JevAvailable}}<button>Choose tools with Jev</button><p class="help">Jev sends tool names, descriptions and schemas to TypeSafe for suggestions.</p>{{end}}</form>
<script>
if (sessionStorage.getItem('setup-tools') === location.pathname) {
 sessionStorage.removeItem('setup-tools');
 const form = document.getElementById('setup-tools');
 const status = document.getElementById('setup-status');
 const original = status.textContent;
 status.textContent = 'Fetching tools…';
 form.hidden = true;
 window.addEventListener('pageshow', event => {
  if (event.persisted) { form.hidden = false; status.textContent = original; }
 });
 form.requestSubmit(form.elements.skip_jev);
}
</script>
{{end}}
<p class="help endpoint">{{.URL}} · <a href="/connections/{{.ID}}/settings">Settings</a></p>
{{end}}</div>
{{else if .ToolReview}}
{{$firstReview := and .Added (eq .Added (len .Rows)) (not .Draft.Removed)}}
<div class="permissions"><a href="/connections">← Connections</a>
{{if $firstReview}}
<h1>Choose tools for {{.Connection.ID}}</h1>
<p class="sub">{{.Added}} tool{{if ne .Added 1}}s{{end}} · No access until you finish setup</p>
{{else}}
<div class="connection-heading"><h1>{{.Connection.ID}}</h1></div>
<p class="sub endpoint">{{if .Connection.Relay}}Local relay · served by a paired device{{else}}{{.Connection.URL}}{{end}}</p>
<nav class="tabs" aria-label="Connection pages"><a href="/connections/{{.Connection.ID}}/tools" aria-current="page">Tools &amp; permissions</a><a href="/connections/{{.Connection.ID}}/settings">Settings</a></nav>
{{if or (not .Refreshed) (ne .Connection.Health.Status "Healthy")}}{{template "connection-health" .Connection}}{{end}}
{{end}}
{{if .Connection.JavaScript}}<section class="card"><h2>Installed JavaScript bundle</h2><p class="help">Refresh tools to review this bundle; metadata review never executes JavaScript. Only tools pinned to this exact artifact can run.</p>{{if .Connection.ReviewRequired}}<p class="note" role="status">Bundle or credentials changed. Previous tool definitions are unavailable until you refresh tools and save the new review.</p>{{end}}{{if .Connection.SecretUnavailable}}<p class="error" role="alert">The referenced secret is missing, denied, disabled or unsuitable for API authentication. Tools cannot run. <a href="/secrets">Manage secrets</a>, then refresh tools and save a new review.</p>{{end}}<dl><dt>Artifact</dt><dd><code>{{.Connection.Artifact}}</code></dd><dt>HTTP origin</dt><dd>{{.Connection.URL}}</dd>{{if .Connection.SecretRef}}<dt>Stored secret</dt><dd><code>{{.Connection.SecretRef}}</code> · broker-injected; never supplied to JavaScript</dd>{{end}}</dl><details><summary>Source and HTTP capabilities</summary><h3>Source</h3><pre>{{.Connection.Source}}</pre><h3>Manifest</h3><pre>{{.Connection.Manifest}}</pre></details></section>{{end}}
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}{{if .Connection.Disabled}}<p class="note">This connection is disabled. Agents can't find or call its tools. <a href="/connections/{{.Connection.ID}}/settings">Enable it in Settings →</a></p>{{end}}
<form id="refresh-tools" method="post" action="/connections/{{.Connection.ID}}/discover"></form>
{{if .Ticket}}
<form id="policies" method="post" action="/connections/{{.Connection.ID}}/tools" data-pending="{{.Pending}}" {{if $firstReview}}class="first-review"{{end}}><input type="hidden" name="ticket" value="{{.Ticket}}">
{{if not $firstReview}}
<section class="tool-overview card">
<div class="review-heading"><div role="status">
{{if .Saved}}<h2>Permissions saved</h2>
{{else if or .Draft.Changes .Draft.Removed}}<h2>Review changes</h2>
<p>{{.Added}} new · {{.Changed}} changed · {{len .Draft.Removed}} removed · {{.Unchanged}} unchanged</p>
{{else if not .Rows}}<h2>{{if .Refreshed}}No tools found{{else}}No tools saved{{end}}</h2>
{{else if and .Refreshed (not .Error)}}<h2>Tools up to date</h2>
{{else}}<h2>Tool access</h2>{{end}}
{{if not .Pending}}<p class="help" id="saved-counts"></p>{{end}}
</div>
{{if and .Connection.Relay (not .Connection.RelayCode)}}<a class="button primary" href="/integrations/devices/{{.Connection.ID}}">Pair device</a>
{{else if not .Connection.ReviewOAuth}}
<div class="refresh-tools"><button type="submit" formnovalidate class="{{if not .Rows}}primary{{end}}" formaction="/connections/{{.Connection.ID}}/discover">Refresh tools</button>{{if .JevAvailable}}<details class="refresh-options" name="policy-explanation"><summary aria-label="Refresh options"><svg viewBox="0 0 16 16" width="16" height="16" fill="currentColor" aria-hidden="true"><circle cx="3" cy="8" r="1.25"/><circle cx="8" cy="8" r="1.25"/><circle cx="13" cy="8" r="1.25"/></svg></summary><div class="suggestion-popover"><button type="submit" formnovalidate name="skip_jev" value="true" formaction="/connections/{{.Connection.ID}}/discover">Refresh without Jev</button><p class="help">Keep tool metadata here.</p></div></details>{{end}}</div>
{{end}}</div>
{{if .Pending}}<p class="help">Preview only. Save to apply these permissions.{{if .Changed}} Changed tools require approval again unless blocked.{{end}}</p>
{{else if .Rows}}<p class="help" id="autosave-hint" hidden>Individual permissions save immediately. Saving cancels queued requests.</p>
{{else if not .Rows}}<p class="help">Agents have no access. {{if .Refreshed}}The server returned an empty list.{{else if .Connection.ReviewOAuth}}Connect your account first.{{else if and .Connection.Relay (not .Connection.RelayConnected)}}Connect the device first.{{else}}Refresh tools, choose permissions and save to finish setup.{{end}}</p>{{end}}
{{if .Draft.Removed}}<details open><summary>Removed on save</summary><ul>{{range .Draft.Removed}}<li><code>{{.}}</code></li>{{end}}</ul></details>{{end}}
{{if .JevAvailable}}<p class="help">On refresh, Jev suggests permissions via TypeSafe using tool names, descriptions and schemas. Suggestions never change access.</p>{{else if .Added}}<details><summary>About suggested permissions</summary><p class="help">Automatic suggestions unavailable: TYPESAFE_API_KEY is not set.</p></details>{{end}}
</section>
{{end}}
<details class="access-settings"><summary>Thread access &amp; default permission <span id="default-summary"></span></summary>
<fieldset class="connection-access"><legend>Thread access</legend><label><input type="checkbox" name="private_connection" value="true" {{if .Draft.Private}}checked{{end}}><span><strong>Private connection</strong><small>Only expose this connection in your private, non-multiplayer threads where no non-owner can influence the call.</small></span></label></fieldset>
{{if .Connection.InheritedPrivate}}<p class="note">The stored secret requires private solo threads regardless of this connection's thread setting.</p>{{end}}
<fieldset class="permission-default"><legend>Default permission for tools</legend><p class="help">Applies to tools without an exception.</p>
<div class="default-options"><label><input type="radio" name="default_policy" value="deny" {{if eq .Draft.Default "deny"}}checked{{end}}><span>Block</span></label><label><input type="radio" name="default_policy" value="require_approval" {{if eq .Draft.Default "require_approval"}}checked{{end}}><span>Require approval</span></label><label><input type="radio" name="default_policy" value="allow" {{if eq .Draft.Default "allow"}}checked{{end}}><span>Allow</span></label></div>
<p id="default-warning" class="default-warning" {{if ne .Draft.Default "allow"}}hidden{{end}}>Tools using this default run without approval. Check the preview before saving.</p></fieldset>
</details>
<div id="exceptions-card" class="card exceptions-card" {{if not .Rows}}hidden{{end}}><div class="exceptions-heading" {{if $firstReview}}hidden{{end}}><h2 id="tools-heading">Tools</h2>
<div id="tool-navigation" class="tool-navigation" hidden><button type="button" class="text-button" data-view="all">All tools</button>{{if .Draft.Changes}}<button type="button" class="text-button" data-view="changes">New or changed</button>{{end}}<button type="button" class="text-button" data-view="exceptions">Exceptions</button></div></div>
<div class="exception-search" id="exception-search" hidden><label class="visually-hidden" for="tool-search">Search tools</label><input type="search" id="tool-search" placeholder="Search tools…"><button type="button" id="add-exception">Add exception</button></div>
<div id="bulk-actions" class="bulk-actions" hidden><span id="selection-count">0 selected</span><button type="button" data-policy="allow">Allow</button><button type="button" data-policy="require_approval">Require approval</button><button type="button" data-policy="deny" class="danger">Block</button><button type="button" data-policy="inherit">Use default</button><button type="button" class="text-button" id="clear-selection">Clear</button></div>
<div class="policy-columns"><input id="select-visible" class="tool-select" type="checkbox" aria-label="Select visible tools"><span>Tool</span><span class="permission-column">Permission</span><span></span></div>
{{range $i,$row := .Rows}}<div class="policy-row" data-tool="{{$row.Tool.ID}}" data-change="{{$row.Change}}"><input type="checkbox" class="tool-select" aria-label="Select {{$row.Tool.ID}}"><details><summary>{{$row.Tool.Name}} {{if and $row.Change (not $firstReview)}}<span class="badge">{{$row.Change}}</span>{{end}}</summary><p><code>{{$row.Tool.ID}}</code></p><p>{{$row.Tool.Description}}</p><p class="help">Provider description · not a safety guarantee</p><pre>{{$row.Schema}}</pre></details><div class="policy-choice"><label class="visually-hidden" for="policy-{{$i}}">Permission for {{$row.Tool.Name}}</label><select class="tool-policy" id="policy-{{$i}}" name="policy_{{$i}}"><option value="inherit" {{if eq $row.Tool.Policy ""}}selected{{end}}>Use connection default</option><option value="deny" {{if eq $row.Tool.Policy "deny"}}selected{{end}}>Block</option><option value="require_approval" {{if eq $row.Tool.Policy "require_approval"}}selected{{end}}>Require approval</option><option value="allow" {{if eq $row.Tool.Policy "allow"}}selected{{end}}>Allow</option></select>{{template "suggestion" $row}}</div><button type="button" class="remove-exception" aria-label="Remove exception for {{$row.Tool.Name}}" title="Use connection default" hidden><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 10v7m4-7v7"/></svg></button></div>{{end}}
<p id="no-matches" class="help" hidden></p>
<p id="tool-count" class="help"></p></div>
<div class="policy-footer">
<p id="permission-counts"></p>
{{if .Draft.Changes}}<label class="confirm-access"><input type="checkbox" name="confirm_access" value="true" required> I reviewed which new or changed tools can run without approval.</label>{{end}}
<div class="actions"><button class="primary">{{if $firstReview}}Finish setup{{else}}Save changes{{end}}</button><a class="button" href="{{if $firstReview}}/connections{{else}}/connections/{{.Connection.ID}}/tools{{end}}">Discard</a></div>
<p class="help">Saving cancels queued requests. Edits expire in ten minutes.</p></div>
<div id="save-feedback" class="policy-footer" hidden><span id="edit-status" role="status"></span> <button type="button" id="undo" hidden>Undo</button><a href="/connections/{{.Connection.ID}}/tools" hidden>Reopen permissions</a></div></form>
<script>
(() => {
 const form = document.getElementById('policies');
 const rows = Array.from(form.querySelectorAll('.policy-row'));
 const search = document.getElementById('tool-search');
 const card = document.getElementById('exceptions-card');
 const selectAll = document.getElementById('select-visible');
 const status = document.getElementById('edit-status');
 const defaults = form.querySelectorAll('input[name="default_policy"]');
 const setup = form.classList.contains('first-review');
 let view = !setup && rows.some(row => row.dataset.change) ? 'changes' : 'all';
 let dirty = form.dataset.pending === 'true';
 const footer = form.querySelector('.policy-footer');
 const confirmAccess = form.querySelector('.confirm-access input');
 footer.hidden = !dirty;
 const hint = document.getElementById('autosave-hint');
 if (hint) hint.hidden = false;
 const feedback = document.getElementById('save-feedback');
 const undo = document.getElementById('undo');
 let dismiss;
 let saving = false;
 form.querySelectorAll('.policy-suggestion, .refresh-options').forEach(explanation => explanation.addEventListener('toggle', () => {
  if (!explanation.open) return;
  explanation.classList.remove('above');
  const panel = explanation.querySelector('.suggestion-popover');
  const bounds = panel.getBoundingClientRect();
  if (bounds.bottom > innerHeight && explanation.getBoundingClientRect().top > bounds.height + 6) explanation.classList.add('above');
  panel.scrollIntoView({ block: 'nearest', inline: 'nearest' });
 }));
 form.addEventListener('keydown', event => {
  if (event.target === search && event.key === 'Enter') event.preventDefault();
  if (event.key !== 'Escape') return;
  const explanation = form.querySelector('.policy-suggestion[open], .refresh-options[open]');
  if (explanation) { explanation.open = false; explanation.querySelector('summary').focus(); }
 });
 document.addEventListener('click', event => {
  form.querySelectorAll('.policy-suggestion[open], .refresh-options[open]').forEach(explanation => {
   if (!explanation.contains(event.target)) explanation.open = false;
  });
 });
 function filter() {
  const query = search.value.toLowerCase().trim();
  const activeView = query && view !== 'changes' ? 'all' : view;
  const defaultPolicy = form.querySelector('input[name="default_policy"]:checked').value;
  const defaultLabel = { deny: 'Block', require_approval: 'Require approval', allow: 'Allow' }[defaultPolicy];
  const access = form.elements.private_connection.checked ? 'Private · ' : '';
  document.getElementById('default-summary').textContent = access + defaultLabel;
  const counts = {allow: 0, require_approval: 0, deny: 0};
  let newAllows = 0;
  for (const row of rows) {
   const policy = row.querySelector('.tool-policy');
   policy.querySelector('option[value="inherit"]').textContent = 'Default: ' + defaultLabel;
   const exception = policy.value !== 'inherit';
   const effective = exception ? policy.value : defaultPolicy;
   counts[effective]++;
   if (row.dataset.change && effective === 'allow') newAllows++;
   row.hidden = !row.querySelector('details').textContent.toLowerCase().includes(query) || (activeView === 'exceptions' && !exception) || (activeView === 'changes' && !row.dataset.change);
   row.querySelector('.remove-exception').hidden = activeView !== 'exceptions' || !exception;
   if (row.hidden) row.querySelector('.tool-select').checked = false;
  }
  if (confirmAccess) {
   confirmAccess.required = newAllows > 0;
   confirmAccess.parentElement.hidden = !newAllows;
  }
  const summary = counts.allow + ' allowed · ' + counts.require_approval + ' by approval · ' + counts.deny + ' blocked';
  document.getElementById('permission-counts').textContent = (setup ? '' : 'After saving: ') + summary;
  const saved = document.getElementById('saved-counts');
  if (saved && rows.length && !dirty) saved.textContent = summary;
  const visible = rows.filter(row => !row.hidden);
  const selected = visible.filter(row => row.querySelector('.tool-select').checked).length;
  const exceptions = rows.filter(row => row.querySelector('.tool-policy').value !== 'inherit').length;
  selectAll.checked = visible.length > 0 && selected === visible.length;
  selectAll.indeterminate = selected > 0 && selected < visible.length;
  card.classList.toggle('bulk-mode', activeView !== 'exceptions');
  document.getElementById('tools-heading').textContent = query ? 'Search results (' + visible.length + ')' : view === 'exceptions' ? 'Exceptions (' + exceptions + ')' : view === 'all' ? 'All tools (' + rows.length + ')' : 'New or changed tools';
  search.placeholder = view === 'changes' ? 'Search new or changed tools…' : 'Search tools…';
  document.getElementById('add-exception').hidden = activeView !== 'exceptions';
  document.getElementById('exception-search').hidden = !setup && rows.length < 6 && view !== 'exceptions';
  document.getElementById('bulk-actions').hidden = !selected;
  document.getElementById('selection-count').textContent = selected + ' selected';
  document.querySelectorAll('[data-view]').forEach(button => { button.hidden = !query && button.dataset.view === view; });
  document.getElementById('tool-count').textContent = activeView === 'exceptions' ? (rows.length - exceptions) + ' tools use the default' : visible.length + ' of ' + rows.length + ' tools shown';
  document.getElementById('no-matches').hidden = visible.length !== 0;
  document.getElementById('no-matches').textContent = query ? 'No matching tools.' : 'No exceptions. All tools use the connection default.';
 }
 function edited() {
  dirty = true;
  footer.hidden = false;
  if (confirmAccess) confirmAccess.checked = false;
  feedback.hidden = true;
  if (hint) hint.hidden = true;
  filter();
 }
 async function savePermission(row, reverting = false) {
  if (dirty) return edited();
  const select = row.querySelector('.tool-policy');
  const previous = select.querySelector('[selected]').value;
  const ticket = form.elements.ticket;
  clearTimeout(dismiss);
  saving = true;
  feedback.hidden = false;
  undo.hidden = true;
  status.textContent = 'Saving…';
  const controls = form.querySelectorAll('button, select, input');
  controls.forEach(control => control.disabled = true);
  try {
   const body = new URLSearchParams({ticket: ticket.value, tool: row.dataset.tool, policy: select.value});
   const response = await fetch(form.action, {method: 'POST', body});
   if (!response.ok) throw new Error();
   ticket.value = (await response.json()).ticket;
  } catch {
   saving = false;
   status.textContent = 'Save not confirmed. Check the saved permissions before editing again.';
   feedback.querySelector('a').hidden = false;
   return;
  }
  saving = false;
  controls.forEach(control => control.disabled = false);
  for (const option of select.options) option.defaultSelected = option.selected;
  filter();
  status.textContent = reverting ? 'Permission restored' : 'Permission saved';
  undo.hidden = reverting;
  undo.onclick = () => { select.value = previous; savePermission(row, true); };
  dismiss = setTimeout(() => feedback.hidden = true, 8000);
 }
 function show(viewName) {
  view = viewName; search.value = '';
  rows.forEach(row => { row.querySelector('.tool-select').checked = false; });
  filter();
  search.focus();
 }
 footer.querySelector('a').addEventListener('click', event => {
  if (!event.ctrlKey && !event.metaKey && !event.shiftKey) dirty = false;
 });
 document.getElementById('tool-navigation').hidden = false;
 search.addEventListener('input', filter);
 document.querySelectorAll('[data-view]').forEach(button => button.addEventListener('click', () => show(button.dataset.view)));
 document.getElementById('add-exception').addEventListener('click', () => show('all'));
 selectAll.addEventListener('change', () => { rows.filter(row => !row.hidden).forEach(row => { row.querySelector('.tool-select').checked = selectAll.checked; }); filter(); });
 document.getElementById('clear-selection').addEventListener('click', () => { rows.forEach(row => { row.querySelector('.tool-select').checked = false; }); filter(); });
 rows.forEach(row => {
  row.querySelector('.tool-select').addEventListener('change', filter);
  row.querySelector('.tool-policy').addEventListener('change', () => savePermission(row));
  row.querySelector('.remove-exception').addEventListener('click', async () => {
   row.querySelector('.tool-policy').value = 'inherit'; await savePermission(row);
   (row.hidden ? document.getElementById('add-exception') : row.querySelector('.tool-policy')).focus();
  });
 });
 document.querySelectorAll('[data-policy]').forEach(button => button.addEventListener('click', () => {
  const selected = rows.filter(row => !row.hidden && row.querySelector('.tool-select').checked);
  selected.forEach(row => { row.querySelector('.tool-policy').value = button.dataset.policy; });
  edited();
 }));
 defaults.forEach(input => input.addEventListener('change', () => { document.getElementById('default-warning').hidden = input.value !== 'allow'; edited(); }));
 form.querySelector('input[name="private_connection"]')?.addEventListener('change', edited);
 form.addEventListener('submit', event => {
  dirty = false;
  if (event.submitter?.hasAttribute('formaction')) event.submitter.textContent = 'Fetching tools…';
 });
 window.addEventListener('beforeunload', event => { if (dirty || saving) { event.preventDefault(); event.returnValue = ''; } });
 filter();
})();
</script>
{{else}}<p class="help">Open <a href="/connections/{{.Connection.ID}}/tools">saved permissions</a> to edit without fetching the provider.</p><button form="refresh-tools" name="skip_jev" value="true">Refresh tools{{if .JevAvailable}} without Jev{{end}}</button>{{end}}</div>
{{else}}
{{if .Operation}}{{with .Operation}}
<section class="operation">
{{if eq .Status "pending"}}<a href="/approvals">← Approvals</a>
<article class="card receipt" aria-labelledby="receipt-title">
<header class="receipt-head"><span class="receipt-icon" aria-hidden="true">&gt;_</span><div><h1 id="receipt-title">{{$.Title}}</h1><p class="sub">{{.Connection}}</p></div><span class="badge pending" role="status">Pending{{with $.ExpiresIn}} · {{.}} left{{end}}</span></header>
{{if .AmpThreadID}}<p class="receipt-context">{{with $.AmpNames.Project .AmpProjectID}}<span title="Project {{$.Operation.AmpProjectID}}">{{.}}</span><span aria-hidden="true">›</span>{{end}}<a href="https://ampcode.com/threads/{{.AmpThreadID}}" title="Thread {{.AmpThreadID}}{{with .AmpProjectID}} · Project {{.}}{{end}}{{with .AmpWorkspaceID}} · Workspace {{.}}{{end}}">{{or ($.AmpNames.Thread .AmpThreadID) "Open thread"}} ↗</a></p>{{end}}
{{if or .AmpThreadMultiplayer .AmpThreadNonOwnerCanInfluence}}<p class="receipt-warning">Other people can influence this thread.</p>{{end}}
<dl class="receipt-rows">{{if .Account}}<dt>Account</dt><dd><strong>{{.Account}}</strong> <span class="receipt-unverified" title="Label set on the connection. Not checked with the provider.">Unverified</span></dd>{{end}}
<dt>Arguments</dt><dd>{{range $.ArgumentRows}}<div class="receipt-arg"><code>{{index . 0}}</code><span aria-hidden="true">=</span><pre>{{index . 1}}</pre></div>{{else}}None{{end}}</dd>
<dt>Requested</dt><dd><time datetime="{{iso .Created}}">{{ago $.Requested}}</time></dd></dl>
{{if $.CoverageChanged}}<p class="receipt-warning" role="alert">The pending requests this trust would also approve changed. Nothing was approved; review the counts again.</p>{{end}}
<form class="receipt-actions" method="post" action="/operations/{{.ID}}/approve">{{range $trust, $digest := $.TrustDigests}}<input type="hidden" name="shown-{{$trust}}" value="{{$digest}}">{{end}}<button class="primary" name="trust" value="once"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" stroke-width="2"/></svg>Approve once</button>{{if and .AmpUserID .AmpThreadID}}<div class="split-button"><button name="trust" value="thread"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M8 1.5l5.5 2v4c0 3.5-2.4 6-5.5 7-3.1-1-5.5-3.5-5.5-7v-4z" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>Approve &amp; trust all {{.Connection}} tools for this thread</button><details class="split-menu"><summary aria-label="More trust options"><svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M4 6l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.6"/></svg></summary><div class="split-options"><button name="trust" value="thread">Approve &amp; trust all {{.Connection}} tools for this thread{{template "trust-covers" index $.TrustCovers "thread"}}</button><button name="trust" value="thread-tool">Approve &amp; trust {{$.ToolName}} for this thread{{template "trust-covers" index $.TrustCovers "thread-tool"}}</button>{{if .AmpProjectID}}<button name="trust" value="project">Approve &amp; trust all {{.Connection}} tools for {{with $.AmpNames.Project .AmpProjectID}}{{.}}{{else}}this project{{end}}{{template "trust-covers" index $.TrustCovers "project"}}</button><button name="trust" value="project-tool">Approve &amp; trust {{$.ToolName}} for {{with $.AmpNames.Project .AmpProjectID}}{{.}}{{else}}this project{{end}}{{template "trust-covers" index $.TrustCovers "project-tool"}}</button>{{end}}</div></details></div>{{end}}<button class="danger" formaction="/operations/{{.ID}}/deny"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M4 4l8 8M12 4l-8 8" fill="none" stroke="currentColor" stroke-width="2"/></svg>Deny</button></form>
{{with index $.TrustCovers "thread"}}<p class="trust-note">Trusting this thread also approves {{.}} other pending request{{if ne . 1}}s{{end}} it covers. The menu shows counts for each option.</p>{{end}}
</article>
<script>
(() => {
 const menu = document.querySelector('.split-menu');
 if (!menu) return;
 const close = () => { if (menu.open) menu.open = false; };
 document.addEventListener('click', event => { if (!menu.contains(event.target)) close(); });
 document.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || !menu.open) return;
  close();
  menu.querySelector('summary').focus();
 });
})();
</script>
{{else}}<a href="/audit">← Audit</a><div class="heading"><h1>{{$.Title}}</h1></div>
<p class="sub"><code>{{.Tool}}</code> · {{.Account}} <small>(configured account label)</small></p>
{{if .AmpThreadID}}<p class="attribution"><a href="https://ampcode.com/threads/{{.AmpThreadID}}" title="Thread {{.AmpThreadID}}">{{or ($.AmpNames.Thread .AmpThreadID) "Open Amp thread"}} ↗</a> · Amp identity verified. Not human approval or model attestation.</p>{{end}}
{{template "operation-status" $}}<p class="help live-error" role="alert" hidden></p>
<details class="card"><summary>Request details</summary><dl><dt>Request ID</dt><dd><code>{{.ID}}</code></dd><dt>Tool</dt><dd><code>{{.Tool}}</code></dd><dt>Connection</dt><dd>{{.Connection}}</dd></dl><h3>Exact arguments</h3><pre>{{$.Arguments}}</pre></details>
<details class="card"><summary>Identity &amp; audit</summary><dl><dt>Amp user</dt><dd><code>{{.AmpUserID}}</code> (verified)</dd>{{if .AmpWorkspaceID}}<dt>Amp workspace</dt><dd><code>{{.AmpWorkspaceID}}</code> (verified)</dd>{{end}}{{if .AmpProjectID}}<dt>Amp project</dt><dd>{{with $.AmpNames.Project .AmpProjectID}}<strong>{{.}}</strong><br>{{end}}<code>{{.AmpProjectID}}</code> (verified)</dd>{{end}}{{if .AmpThreadID}}<dt>Amp thread</dt><dd>{{with $.AmpNames.Thread .AmpThreadID}}<strong>{{.}}</strong><br>{{end}}<code>{{.AmpThreadID}}</code> (verified)</dd>{{end}}{{if .AmpThreadContext}}<dt>Thread visibility</dt><dd><code>{{.AmpThreadVisibility}}</code> (verified at submission)</dd><dt>Multiplayer</dt><dd>{{if .AmpThreadMultiplayer}}Active{{else}}Inactive{{end}} (verified at submission)</dd><dt>Non-owner influence</dt><dd>{{if .AmpThreadNonOwnerCanInfluence}}Allowed{{else}}Not allowed{{end}} (verified at submission)</dd>{{end}}{{if .Private}}<dt>Connection access</dt><dd>Private solo threads only</dd>{{end}}{{if .ApprovalScope}}<dt>Standing approval</dt><dd>This {{.ApprovalScope}} · <code>{{.ApprovalGrant}}</code></dd>{{end}}<dt>Upstream account</dt><dd>{{.Account}} <small>(configured label, not verified identity)</small></dd><dt>Calling model</dt><dd>{{if .Model}}{{.Model}} — client-reported, unverified{{else}}Unknown — not supplied by client{{end}}</dd><dt>Request digest</dt><dd><code>{{.Digest}}</code></dd></dl></details>{{end}}</section>{{end}}
{{else if eq .Section "account"}}<h1>Account</h1><p class="sub">Signed in with Amp.</p><section class="card"><h2>Amp account</h2><p><span class="badge succeeded">Signed in</span></p><dl><dt>Amp ID</dt><dd><code>{{.AmpID}}</code></dd></dl><p class="help">Your connections, credentials, policies, approvals and history are isolated to your Amp account.</p></section>
{{else if eq .Section "integrations"}}<div class="heading"><div><h1>Integrations</h1><p class="sub">Connect native services and expose governed capabilities to agents.</p></div></div><div class="integration-grid"><section class="card integration-card"><span class="provider-mark" aria-hidden="true">F</span><h2>Fly.io {{if .FlyConfigured}}<span class="badge succeeded integration-status">Connected</span>{{end}}</h2><p class="sub">Let approved or permitted agents redeem short-lived tokens for flyctl and the Machines API.</p><div class="actions"><a class="button {{if not .FlyConfigured}}primary{{end}}" href="/integrations/fly">{{if .FlyConfigured}}Manage{{else}}Connect{{end}}</a></div></section><section class="card integration-card"><h2>Reviews</h2><p class="sub">Review approved GitHub repositories in Amp orbs with tenant-scoped Apps and execution credentials.</p><a class="button" href="/integrations/reviews">Manage Reviews →</a></section><section class="card integration-card"><h2>JavaScript</h2><p class="sub">Review agent-proposed API adapters and manage their source, secret references and governed tools.</p><a class="button" href="/integrations/javascript">Manage integrations →</a></section><section class="card integration-card"><h2>Local devices</h2><p class="sub">Pair a companion app on your own computer that serves tools from it, with no open port or tunnel.</p><a class="button" href="/integrations/devices">Manage devices →</a></section></div>
{{else if eq .Section "connections"}}<div class="heading connections-heading"><div><h1>Connections</h1><p class="sub">Manage remote MCP servers, credentials and the tools agents can use.</p>{{if .Connections}}{{template "connection-summary" .Summary}}{{end}}</div><div class="heading-actions">{{if gt (len .Connections) 5}}<input id="connection-filter" type="search" placeholder="Filter connections" aria-label="Filter connections" autocomplete="off" hidden>{{end}}{{if .Connections}}<button id="test-all" type="button" hidden>Test all</button>{{end}}<a class="button primary" href="/connections/new">Add MCP</a></div></div>
<div class="connection-list">{{if .Connections}}<table class="connection-table"><thead><tr><th scope="col">Connection</th><th scope="col">Status</th><th scope="col">Tools</th><th scope="col">Last call</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead><tbody>{{range .Connections}}{{template "connection-row" .}}{{end}}</tbody></table><div id="connection-filter-empty" class="empty" hidden><p>No connections match.</p></div>{{else}}<div class="empty"><h2>No connections yet</h2><p>Add a server, connect credentials, then review its tools.</p></div>{{end}}</div>
{{else if eq .Section "audit"}}{{if .RawAudit}}<div class="heading"><h1>Raw audit events</h1><a href="/audit">← Request history</a></div><p class="sub">The latest 200 events, including configuration changes. Newest first · {{.Zone}}.</p><div id="audit-live" class="card scroll" data-live hx-get="{{.Current}}" hx-trigger="live-update from:body queue:last">{{template "audit-list" .}}</div><p class="help live-error" role="alert" hidden></p>{{else}}{{template "audit-history" .}}{{end}}
{{else}}<h1>Approvals</h1><p class="sub">Review requests and manage standing approvals. <a href="/iphone">iPhone approvals</a></p><nav class="tabs" aria-label="Approval views"><a href="/approvals" {{if ne .Section "approval-grants"}}aria-current="page"{{end}}>Needs approval</a><a href="/approval-grants" {{if eq .Section "approval-grants"}}aria-current="page"{{end}}>Standing approvals</a></nav>
{{if eq .Section "approval-grants"}}<h2>Standing approvals</h2><p class="sub">Saved approvals allow matching calls until they expire or you revoke them. Expiry or revocation stops queued calls, but cannot cancel directly approved requests or calls already running.</p>
<div class="card scroll">{{if .ApprovalGrants}}<table class="approval-grants"><thead><tr><th>Allowed calls</th><th>Connection</th><th>Scope</th><th>Amp context</th><th>Expiry</th><th></th></tr></thead><tbody>
{{range .ApprovalGrants}}<tr><td>{{if eq .Breadth "exact"}}Same tool + same arguments<br><code>{{.Tool}}</code><br><a href="/operations/{{.OperationID}}">View exact request</a>{{else if eq .Breadth "connection"}}All tools{{else}}Tool + any arguments<br><code>{{.Tool}}</code>{{end}}</td>
<td><code>{{.Connection}}</code></td><td>{{if eq .Scope "thread"}}This thread{{else}}This project{{end}}</td>
<td>{{if eq .Scope "thread"}}{{with $.AmpNames.Thread .AmpThreadID}}<strong>{{.}}</strong><br>{{end}}<a href="https://ampcode.com/threads/{{.AmpThreadID}}">{{.AmpThreadID}}</a>{{else}}{{with $.AmpNames.Project .AmpProjectID}}<strong>{{.}}</strong><br>{{end}}Project <code>{{.AmpProjectID}}</code>{{if .AmpWorkspaceID}}<br><small>Workspace {{with $.AmpNames.Workspace .AmpProjectID .AmpWorkspaceID}}{{.}} · {{end}}<code>{{.AmpWorkspaceID}}</code></small>{{end}}{{end}}</td>
<td>{{if eq .Expiry "never"}}Until revoked{{else}}{{.Expires.UTC.Format "2006-01-02 15:04:05 UTC"}}{{end}}</td><td><form method="post" action="/approval-grants/{{.ID}}/revoke"><button class="danger">Revoke</button></form></td></tr>{{end}}
</tbody></table>{{else}}<p class="sub">No standing approvals. Approvals you remember during request review appear here.</p>{{end}}</div>
{{else}}{{with .Bulk}}<p class="success" role="status">{{if eq .Decided "approved"}}Approved{{else}}Denied{{end}} {{.Count}} request{{if ne .Count 1}}s{{end}}.{{with .Skipped}} {{.}} skipped: already decided or expired.{{end}}</p>{{end}}<div id="operations-live" class="card scroll" data-live hx-get="/approvals" hx-trigger="live-update from:body queue:last">{{template "operations-list" .}}</div><p class="help live-error" role="alert" hidden></p>{{end}}{{end}}
{{end}}</main></div>
</body></html>
{{- define "audit-list"}}<table class="audit-list"><thead><tr><th>Time</th><th>Sequence</th><th>Operation</th><th>Transition</th><th>Actor</th></tr></thead><tbody>{{range .Events}}<tr><td><time datetime="{{iso .Time}}">{{stamp .Time $.Zone}}</time></td><td>{{.Sequence}}</td><td>{{if .Operation}}<a href="/operations/{{.Operation}}">{{.Operation}}</a>{{else}}—{{end}}</td><td>{{.Kind}}</td><td>{{with index $.ActorNames .Actor}}<strong>{{.}}</strong><br>{{end}}{{.Actor}}</td></tr>{{else}}<tr><td colspan="5">No events yet.</td></tr>{{end}}</tbody></table>{{end}}
{{- define "operations-list"}}{{if .Operations}}<form id="bulk-approvals" method="post" action="/approvals/bulk"><div class="bulk-bar">{{if gt (len .ThreadGroups) 1}}<label class="bulk-all" hidden><input type="checkbox" data-select-all> Select all</label>{{end}}<span class="bulk-decide"><button class="primary" name="decision" value="approve">Approve selected once</button><button class="danger" name="decision" value="deny">Deny selected</button></span></div>
<table class="operation-list">{{range .ThreadGroups}}<tbody><tr class="thread-row"><th colspan="2" scope="rowgroup"><label><input type="checkbox" data-select-group aria-label="Select all from this thread"><span>{{if .Thread}}{{with $.AmpNames.Project .Project}}{{.}} › {{end}}<span title="Thread {{.Thread}}">{{or ($.AmpNames.Thread .Thread) .Thread}}</span>{{else}}No Amp thread{{end}}</span></label>{{if .Influenced}}<span class="thread-shared" title="Amp reported other people can influence this thread.">Shared thread</span>{{end}}</th></tr>{{range .Operations}}<tr><td class="select"><input type="checkbox" name="id" value="{{.ID}}" aria-label="Select {{.ID}}"></td><td><a href="/operations/{{.ID}}"><strong>{{.Tool}}</strong></a><span class="request-id">{{.ID}}{{with .Account}} · {{.}}{{end}}</span></td></tr>{{end}}</tbody>{{end}}</table></form><p class="help">Showing up to 100 most recent pending requests.</p>{{else}}<div class="empty"><h2>Nothing needs your approval</h2><p>New requests that require approval will appear here.</p></div>{{end}}{{end}}`))

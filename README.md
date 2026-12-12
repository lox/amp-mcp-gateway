# Amp MCP Gateway

Amp MCP Gateway puts remote MCP servers and native integrations behind one
Streamable HTTP MCP connection. It centralizes credentials, lets owners review
or deny consequential tool calls in a browser, and keeps a durable history of
requests and outcomes.

The gateway exposes seven tools to agents:

- `find_tools` searches the owner's reviewed tool catalogue.
- `call_tools` submits one tool call for execution or human approval.
- `get_operation` returns the persisted status and result.
- `propose_policy_changes` prepares permission changes for human review.
- `propose_integration` prepares a [JavaScript adapter](docs/javascript.md) for owner review and installation.
- `list_reviews` and `get_review` read the account's [code reviews](docs/reviews.md#inspect-reviews-from-an-agent) without changing them.

Extension-aware clients also discover a [gateway usage skill](docs/dev.md#mcp-usage-skills),
with instructions loaded only when needed.

It is self-hosted and supports isolated owner accounts on one shared host. Each
account has separate connections, credentials, approvals, and history. Remote
MCP connections can use OAuth or bearer tokens; governed native tools use the
same policy, approval, and audit path. A [local relay](docs/local-relay.md)
serves tools from your own computer, such as read-only iMessages and Contacts
from a Mac, without opening a port. To let agents use a local Chrome tab, use
[Amp Browser Bridge](https://github.com/lox/amp-browser-bridge). Owners can also
store encrypted secrets and approve access for individual Amp threads or projects.
The Reviews integration runs GitHub App reviews for explicitly approved repositories.

This is a prototype, not a production security certification. In particular,
an upstream timeout may mean a write succeeded: the gateway records the outcome
as `unknown` and never retries it automatically.

## Get started

The disposable demo requires Linux or macOS, Git, and curl. It installs pinned
Go and Node.js toolchains through mise and uses only fake local services.

```sh
git clone https://github.com/lox/amp-mcp-gateway.git
cd amp-mcp-gateway
.agents/setup
export PATH="$HOME/.local/bin:$PATH"
mise run check
mise run dev
```

Open <http://localhost:8080>, sign in with `demo-only`, and select **Connect /
reconnect OAuth**. You can then discover the included tools, run the allowed echo
tool, and review a notes request that requires approval. Nothing in the demo
connects to a real account.

To connect another MCP client, configure a Streamable HTTP connection to `/mcp`.
Production deployments use [Amp Workload Identity](https://ampcode.com/docs/customize/mcp#amp-workload-identity);
the demo client reads its disposable bearer token from `.local/` without printing
it.

## Documentation

- [Architecture](docs/architecture.md): where the gateway enforces account isolation,
  approval, dispatch and recovery rules, and how it stores encrypted records.
- [Development guide](docs/dev.md): runnable examples, remote MCP setup, native
  integrations, deployment, identity, and security boundaries.
- [iPhone approvals](docs/iphone.md): pair a phone, enable push and review pending calls.
- [Local MCP relay](docs/local-relay.md): pair a companion app, such as the
  Mac app for Messages and Contacts, that serves tools from your own computer.
- [JavaScript adapters](docs/javascript.md): isolated API tools, installation,
  HTTP capabilities, resource limits and upgrade safety.
- [Reviews](docs/reviews.md): GitHub Apps, execution credentials, review lifecycle
  and migration from amp-reviewbot.
- [Feature matrix and TODOs](docs/todo.md): implemented capabilities, known gaps,
  and future work.
- [Delivery plan](docs/plan.md): sequencing and acceptance criteria.

Run `mise run check` before submitting changes.

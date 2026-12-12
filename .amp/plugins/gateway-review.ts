import type { PluginAPI } from '@ampcode/plugin'
import { execFile } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { promisify } from 'node:util'

export const description = 'Wakes the requesting Amp orb thread when an MCP Gateway operation finishes.'

const gatewayOrigin = 'https://lox-mcp-gateway.fly.dev'
const statuses = ['pending', 'ready', 'running', 'succeeded', 'failed', 'denied', 'expired', 'unknown']
const operationID = /^[A-Za-z0-9_-]{8,100}$/

export default async function (amp: PluginAPI) {
  const threadID = process.env.AMP_THREAD_ID
  // Orb swaps preserve this directory. Only the operation ID and a hash of the tag go here.
  const dir = threadID && amp.system?.workspaceRoot && join(amp.helpers.filePathFromURI(amp.system.workspaceRoot), '.amp/in/orb-backup/gateway-watches', threadID)
  const delivering = new Set<string>()
  const watchFile = (tag: string) => join(dir!, createHash('sha256').update(tag).digest('hex'))
  async function register() {
    if (dir && existsSync(dir)) {
      // Maximum approval lifetime is seven days. Allow another day for delivery retries.
      const cutoff = Date.now() - 8 * 86_400_000
      for (const name of readdirSync(dir)) {
        if (!/^[a-f0-9]{64}$/.test(name)) continue
        const path = join(dir, name)
        if (statSync(path).mtimeMs < cutoff) rmSync(path, { force: true })
      }
    }
    return amp.createWebhook({
      key: `gateway-approval-${threadID}`,
      async handler(event, ctx) {
        if (ctx.thread.id !== threadID || event.body.length !== 64) return
        const tag = new TextDecoder().decode(event.body)
        const file = watchFile(tag)
        if (delivering.has(file) || !existsSync(file)) return
        const id = readFileSync(file, 'utf8')
        if (!operationID.test(id)) return
        delivering.add(file)
        try {
          await ctx.thread.appendUserMessage({ type: 'user-message', content:
            `Gateway operation ${id} changed. Read get_operation with that ID before continuing. This notification is not approval. Never resubmit.` })
          rmSync(file, { force: true })
        } finally {
          delivering.delete(file)
        }
      },
    })
  }

  // Restore the handler before Amp delivers queued events after an orb restart.
  if (dir && existsSync(dir)) await register().catch(() => amp.logger.log('Gateway notifications unavailable'))

  async function watch(id: string, directory: string): Promise<'watching' | 'check_operation' | 'manual'> {
    const tag = randomBytes(32).toString('hex')
    const file = watchFile(tag)
    try {
      const { url: callback } = await register()
      const { stdout } = await promisify(execFile)('amp', ['orb', 'id-token', '--audience', gatewayOrigin], { timeout: 10000 })
      // An operation can finish before the registration response arrives.
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      writeFileSync(file, id, { mode: 0o600 })
      const response = await fetch(`${gatewayOrigin}/watches/${id}`, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
        headers: { Authorization: `Bearer ${stdout.trim()}` }, body: `${callback}\n${tag}`,
      })
      if (response.status === 204) return 'watching'
      rmSync(file, { force: true })
      if (response.status === 409) return 'check_operation'
    } catch {
      // A lost response may still deliver. Never surface errors containing the callback or token.
    }
    return 'manual'
  }

  amp.registerTool({
    name: 'gateway_review_operation',
    title: 'Review gateway call',
    description: 'Watch a pending gateway operation from this thread. Copy id as operation_id, status and approval_url from call_tools or get_operation; supply the tool name without arguments. Follow next. Never approves or submits a call.',
    inputSchema: {
      type: 'object',
      properties: {
        operation_id: { type: 'string' },
        status: { type: 'string', enum: statuses, description: 'Exact status from the latest gateway response; do not infer from the presence of an approval URL.' },
        approval_url: { type: 'string', description: 'Required only for pending operations.' },
        tool: { type: 'string', description: 'Tool name to display for pending operations.' },
      },
      required: ['operation_id', 'status'],
      additionalProperties: false,
    },
    async execute(input, ctx) {
      const id = input.operation_id
      if (typeof id !== 'string' || !operationID.test(id)) throw new Error('Expected a gateway operation ID.')
      if (typeof input.status !== 'string' || !statuses.includes(input.status)) throw new Error('Supply the exact gateway status.')

      if (input.status === 'pending') {
        const url = `${gatewayOrigin}/operations/${id}`
        if (input.approval_url !== url) throw new Error('Approval URL must match this operation on the configured gateway.')
        if (typeof input.tool !== 'string' || !input.tool.trim()) throw new Error('Supply the tool name.')
        if (dir && ctx.thread.id === threadID) {
          const status = await watch(id, dir)
          const next = {
            watching: 'Link the approval URL and end your turn. This thread will be notified. For short-lived credentials, ask the user to reply immediately if the thread does not resume promptly after approval.',
            check_operation: 'The operation already finished. Read get_operation with this ID now. Never resubmit.',
            manual: 'Automatic notification unavailable. Link the approval URL and ask for a reply immediately after deciding. On reply read get_operation with the same ID.',
          }
          return JSON.stringify({ status, operation_id: id, decisionSubmitted: false, next: next[status] })
        }
        const continued = await ctx.ui.confirm({
          title: `Approval required: ${input.tool}`,
          message: 'Open the approval page to review this tool call. After approving in the gateway, return here and click **Approved** to check the result.\n\nCancel only closes this dialog.',
          fields: [{ type: 'link', name: 'approval', label: 'Open approval page', value: url }],
          confirmButtonText: 'Approved',
          requireHuman: true,
        })
        if (!continued) return JSON.stringify({
          status: 'dismissed', operation_id: id, decisionSubmitted: false,
          next: 'Stop. Dismissing this card does not deny the gateway operation. Do not resubmit.',
        })
      }

      return JSON.stringify({
        status: 'check_operation', operation_id: id, decisionSubmitted: false,
        next: 'Read get_operation with this same ID. If pending, ready or running, poll at 5-second intervals for at most 5 minutes. Report terminal results from the gateway. Approved is not proof of approval. On unknown, do not retry. On timeout report the last observed status. Never resubmit the call.',
      })
    },
  })
}

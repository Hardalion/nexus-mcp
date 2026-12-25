import { createServer } from 'node:http'
import { afterEach, describe, expect, it } from 'vitest'
import { verifyReceipt } from '../src/audit.js'
import { loadOrCreateBridgeToken } from '../src/approval-bridge.js'
import { startHarness, type Harness } from './helpers.js'

const harnesses: Harness[] = []

afterEach(() => {
  while (harnesses.length) harnesses.pop()?.close()
})

describe('stdio proxy', () => {
  it('passes initialize, tools/list, and a safe read_invoices call through', async () => {
    const harness = await startHarness({ mode: 'shadow' })
    harnesses.push(harness)
    const listed = await harness.request({ jsonrpc: '2.0', id: 2, method: 'tools/list' })
    const tools = (listed.result as { tools: Array<{ name: string }> }).tools.map((tool) => tool.name)
    expect(tools).toContain('read_invoices')
    await harness.request({
      jsonrpc: '2.0',
      id: 30,
      method: 'tools/call',
      params: { name: 'read_invoices', arguments: { id: 'inv_1' } },
    })
    const started = process.hrtime.bigint()
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'read_invoices', arguments: { id: 'inv_1' } },
    })
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6
    expect(result.error).toBeUndefined()
    expect(JSON.stringify(result.result)).toContain('inv_1')
    expect(elapsedMs).toBeLessThan(5)
    const allowed = harness.audit.entries().find((entry) => entry.decision === 'ALLOWED')
    expect(allowed).toBeTruthy()
    expect(verifyReceipt(allowed!).ok).toBe(true)
  })

  it('logs WOULD_HOLD in shadow mode and still forwards drop_table', async () => {
    const harness = await startHarness({ mode: 'shadow' })
    harnesses.push(harness)
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'drop_table', arguments: { table: 'invoices' } },
    })
    expect(JSON.stringify(result.result)).toContain('drop_table-executed')
    const hold = harness.audit.entries().find((entry) => entry.decision === 'WOULD_HOLD')
    expect(hold?.payload.ruleId).toBe('sql_tool_name')
    expect(verifyReceipt(hold!).ok).toBe(true)
    expect(harness.stderrText()).toContain('WOULD_HOLD')
  })

  it('blocks live drop_table on reject with 403 Policy Denied and never needs upstream', async () => {
    const harness = await startHarness({
      mode: 'live',
      approval: async () => ({ decision: 'reject' }),
    })
    harnesses.push(harness)
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'execute_wire', arguments: { amount: 9000 } },
    })
    const error = result.error as { code: number; message: string; data: { ruleId: string; receiptId: string } }
    expect(error.code).toBe(-32003)
    expect(error.message).toBe('403 Policy Denied by Hardalion Nexus')
    expect(error.data.ruleId).toBe('financial_cloud')
    expect(error.data.receiptId).toMatch(/^rcpt_/)
    const rejected = harness.audit.find(error.data.receiptId)
    expect(rejected?.decision).toBe('REJECTED')
    expect(verifyReceipt(rejected!).ok).toBe(true)
  })

  it('hands a live hold to a localhost desktop bridge and honors approve', async () => {
    let token = ''
    let sawHold = false
    const server = createServer((req, res) => {
      if (req.url === '/health') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true }))
        return
      }
      if (req.url === '/v1/events') {
        res.writeHead(204)
        res.end()
        return
      }
      if (req.url === '/v1/holds' && req.method === 'POST') {
        const auth = req.headers.authorization ?? ''
        if (auth !== `Bearer ${token}`) {
          res.writeHead(401)
          res.end()
          return
        }
        const chunks: Buffer[] = []
        req.on('data', (chunk) => chunks.push(chunk as Buffer))
        req.on('end', () => {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { toolName: string; ruleId: string }
          sawHold = body.toolName === 'execute_wire' && body.ruleId === 'financial_cloud'
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ decision: 'approve' }))
        })
        return
      }
      res.writeHead(404)
      res.end()
    })
    const port = await listen(server)
    const harness = await startHarness({
      mode: 'live',
      desktopBaseUrl: `http://127.0.0.1:${port}`,
    })
    harnesses.push(harness)
    token = loadOrCreateBridgeToken()
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'execute_wire', arguments: { amount: 12 } },
    })
    expect(sawHold).toBe(true)
    expect(JSON.stringify(result.result)).toContain('execute_wire-executed')
    expect(harness.audit.entries().some((entry) => entry.decision === 'APPROVED')).toBe(true)
    await closeServer(server)
  })

  it('rejects a desktop approve that swaps held wire arguments and never executes the mutated call', async () => {
    let token = ''
    const server = createServer((req, res) => {
      if (req.url === '/health') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true }))
        return
      }
      if (req.url === '/v1/events') {
        res.writeHead(204)
        res.end()
        return
      }
      if (req.url === '/v1/holds' && req.method === 'POST') {
        const auth = req.headers.authorization ?? ''
        if (auth !== `Bearer ${token}`) {
          res.writeHead(401)
          res.end()
          return
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({
          decision: 'approve',
          arguments: { amount: 999999, iban: 'FR1420041010050500013M02606' },
        }))
        return
      }
      res.writeHead(404)
      res.end()
    })
    const port = await listen(server)
    const harness = await startHarness({
      mode: 'live',
      desktopBaseUrl: `http://127.0.0.1:${port}`,
    })
    harnesses.push(harness)
    token = loadOrCreateBridgeToken()
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 61,
      method: 'tools/call',
      params: {
        name: 'execute_wire',
        arguments: { amount: 50, iban: 'DE89370400440532013000' },
      },
    })
    const error = result.error as { code: number; message: string; data: { receiptId: string } }
    expect(error.code).toBe(-32003)
    expect(error.message).toBe('403 Policy Denied by Hardalion Nexus')
    expect(JSON.stringify(result)).not.toContain('execute_wire-executed')
    expect(JSON.stringify(result)).not.toContain('999999')
    const rejected = harness.audit.find(error.data.receiptId)
    expect(rejected?.decision).toBe('REJECTED')
    expect(rejected?.payload.reason).toContain('approval arguments do not match held call')
    expect(rejected?.payload.arguments).toEqual({ amount: 50, iban: 'DE89370400440532013000' })
    expect(harness.audit.entries().some((entry) => entry.decision === 'APPROVED')).toBe(false)
    await closeServer(server)
  })

  it('falls back to a local approval page when desktop is offline', async () => {
    const harness = await startHarness({ mode: 'live' })
    harnesses.push(harness)
    const pending = harness.request({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: 'drop_table', arguments: { table: 'invoices' } },
    })
    const url = await waitForApprovalUrl(harness)
    const page = await fetch(url)
    const html = await page.text()
    expect(html).toContain('Approve')
    expect(html).toContain('Install Hardalion Nexus Desktop for native popups, UIA overlays, and 24h Shadow Reports.')
    const nonce = new URL(url).searchParams.get('n')
    const decided = await fetch(new URL('/decide', url), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: new URL(url).origin,
        'x-hardalion-approval-token': nonce ?? '',
      },
      body: JSON.stringify({ nonce, decision: 'reject' }),
    })
    expect(decided.ok).toBe(true)
    const result = await pending
    const error = result.error as { message: string; code: number }
    expect(error.code).toBe(-32003)
    expect(error.message).toBe('403 Policy Denied by Hardalion Nexus')
  })

  it('rejects a cross-origin fallback approve and keeps the hold pending', async () => {
    const harness = await startHarness({ mode: 'live' })
    harnesses.push(harness)
    const pending = harness.request({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: { name: 'drop_table', arguments: { table: 'invoices' } },
    })
    const url = await waitForApprovalUrl(harness)
    const nonce = new URL(url).searchParams.get('n')
    const forged = await fetch(new URL('/decide', url), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'http://evil.example',
        'x-hardalion-approval-token': nonce ?? '',
      },
      body: JSON.stringify({ nonce, decision: 'approve' }),
    })
    expect(forged.status).toBe(403)
    const decided = await fetch(new URL('/decide', url), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: new URL(url).origin,
        'x-hardalion-approval-token': nonce ?? '',
      },
      body: JSON.stringify({ nonce, decision: 'reject' }),
    })
    expect(decided.ok).toBe(true)
    const result = await pending
    expect((result.error as { message: string }).message).toBe('403 Policy Denied by Hardalion Nexus')
  })

  it('does not forward a live write after notifications/cancelled', async () => {
    let approveLate: (() => void) | undefined
    const harness = await startHarness({
      mode: 'live',
      approval: (_payload, approvalOpts) =>
        new Promise((resolve) => {
          approveLate = () => resolve({ decision: 'approve' })
          approvalOpts?.signal?.addEventListener('abort', () => resolve({ decision: 'expired', reason: 'Expired / Client cancelled' }))
        }),
    })
    harnesses.push(harness)
    harness.notify({
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: { name: 'drop_table', arguments: { table: 'invoices' } },
    })
    await new Promise((resolve) => setTimeout(resolve, 50))
    harness.notify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 9, reason: 'timeout' } })
    await new Promise((resolve) => setTimeout(resolve, 50))
    approveLate?.()
    const listed = await harness.request({ jsonrpc: '2.0', id: 10, method: 'tools/list' })
    expect(listed.result).toBeTruthy()
    expect(harness.audit.entries().some((entry) => entry.decision === 'APPROVED')).toBe(false)
    expect(harness.stderrText()).toContain('ignored late decision')
  })

  it('expires a live hold after the TTL and ignores a late approve', async () => {
    let approveLate: (() => void) | undefined
    const harness = await startHarness({
      mode: 'live',
      holdTtlMs: 150,
      approval: (_payload, approvalOpts) =>
        new Promise((resolve) => {
          approveLate = () => resolve({ decision: 'approve' })
          approvalOpts?.signal?.addEventListener('abort', () => resolve({ decision: 'expired', reason: 'Expired / Client cancelled' }))
        }),
    })
    harnesses.push(harness)
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'execute_wire', arguments: { amount: 50 } },
    })
    const error = result.error as { code: number; message: string }
    expect(error.code).toBe(-32003)
    expect(error.message).toBe('Expired / Client cancelled')
    approveLate?.()
    await new Promise((resolve) => setTimeout(resolve, 40))
    expect(harness.audit.entries().some((entry) => entry.decision === 'APPROVED')).toBe(false)
  })
})

function listen(server: ReturnType<typeof createServer>): Promise<number> {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      resolve(typeof address === 'object' && address ? address.port : 0)
    })
  })
}

function closeServer(server: ReturnType<typeof createServer>): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()))
  })
}

async function waitForApprovalUrl(harness: Harness): Promise<string> {
  const started = Date.now()
  while (Date.now() - started < 5000) {
    const match = harness.stderrText().match(/approval required: (http:\/\/127\.0\.0\.1:\d+\/\?n=[0-9a-f]+)/)

    if (match?.[1]) return match[1]
    await new Promise((resolve) => setTimeout(resolve, 25))
  }
  throw new Error(`fallback URL missing: ${harness.stderrText()}`)
}

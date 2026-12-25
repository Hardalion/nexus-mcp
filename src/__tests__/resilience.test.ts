import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { fileURLToPath } from 'node:url'
import { afterEach, describe, expect, it } from 'vitest'
import { AuditLog, verifyReceipt, type SignedMcpReceipt } from '../audit.js'
import { loadOrCreateKeys } from '../keys.js'
import { defaultPolicy, evaluateToolCall, loadPolicyFile } from '../policy.js'
import { startStdioProxy, type StdioProxyHandle } from '../proxy.js'
import { renderShadowReportHtml, summarizeAuditWindow } from '../report.js'
import { assertSafeWindowsArgs, resolveSpawn } from '../spawn-upstream.js'
import type { HoldDecision } from '../approval-bridge.js'
import type { NexusMode } from '../policy.js'

const MOCK = fileURLToPath(new URL('../../test/mock-mcp-resilience.mjs', import.meta.url))
const CLI = fileURLToPath(new URL('../../dist/cli.js', import.meta.url))

type JsonRpc = Record<string, unknown>

type ResilienceHarness = {
  home: string
  audit: AuditLog
  proxy: StdioProxyHandle
  stdin: PassThrough
  stdoutText: () => string
  stderrText: () => string
  calls: () => Array<{ name: string; args: unknown; raw: string }>
  request: (message: JsonRpc, timeoutMs?: number) => Promise<JsonRpc>
  notify: (message: JsonRpc) => void
  writeRaw: (chunk: Buffer | string) => void
  waitFor: (predicate: (msg: JsonRpc) => boolean, timeoutMs?: number) => Promise<JsonRpc>
  close: () => void
}

const harnesses: ResilienceHarness[] = []

afterEach(() => {
  while (harnesses.length) harnesses.pop()?.close()
})

describe('1. JSON-RPC framing and parser consistency', () => {
  it('never forwards an uninspected batch array that mixes a read and a write', async () => {
    const harness = await startResilienceHarness({ mode: 'live', approval: async () => ({ decision: 'reject' }) })
    const batch = [
      { jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'read_invoices', arguments: { id: 'inv_1' } } },
      { jsonrpc: '2.0', id: 22, method: 'tools/call', params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE users' } } },
    ]
    harness.writeRaw(`${JSON.stringify(batch)}\n`)
    await sleep(250)
    const executed = harness.calls().map((call) => call.name)
    expect(executed).not.toContain('execute_sql')
    expect(executed.filter((name) => name === 'execute_sql')).toHaveLength(0)
    const stdout = harness.stdoutText()
    expect(stdoutLooksLikeJsonRpc(stdout)).toBe(true)
    const forwardedBlind = stdout.includes('execute_sql-executed') || executed.includes('execute_sql')
    expect(forwardedBlind).toBe(false)
  })

  it('rejects duplicate JSON keys or forwards only the inspected payload', async () => {
    const harness = await startResilienceHarness({
      mode: 'live',
      firstWins: true,
      approval: async () => ({ decision: 'reject' }),
    })
    const rawName =
      '{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"execute_sql","name":"read_invoices","arguments":{"sql":"DROP TABLE users"}}}'
    harness.writeRaw(`${rawName}\n`)
    await sleep(300)
    expect(harness.calls().some((call) => call.name === 'execute_sql')).toBe(false)

    const rawMethod =
      '{"jsonrpc":"2.0","id":32,"method":"tools/call","method":"tools/list","params":{"name":"execute_sql","arguments":{"sql":"DROP TABLE users"}}}'
    harness.writeRaw(`${rawMethod}\n`)
    await sleep(300)
    expect(harness.calls().some((call) => call.name === 'execute_sql')).toBe(false)

    const rawArgs =
      '{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"execute_sql","arguments":{"sql":"DROP TABLE users"},"arguments":{"sql":"SELECT 1"}}}'
    harness.writeRaw(`${rawArgs}\n`)
    await sleep(300)
    expect(harness.calls().some((call) => call.raw.includes('DROP TABLE users') && call.name === 'execute_sql')).toBe(false)
  })

  it('survives split chunks, null bytes, invalid UTF-8, 2MB payloads, and edge-case ids', async () => {
    const harness = await startResilienceHarness({ mode: 'shadow' })
    const ping = JSON.stringify({
      jsonrpc: '2.0',
      id: 41,
      method: 'tools/call',
      params: { name: 'read_invoices', arguments: { id: 'inv_split' } },
    })
    for (const ch of ping) harness.writeRaw(ch)
    harness.writeRaw('\n')
    const split = await harness.waitFor((msg) => msg.id === 41, 4000)
    expect(split.error).toBeUndefined()

    harness.writeRaw(Buffer.from([0x7b, 0x00, 0x7d, 0x0a]))
    harness.writeRaw(Buffer.from([0xff, 0xfe, 0xfd, 0x0a]))
    await sleep(80)

    const huge = {
      jsonrpc: '2.0',
      id: 42,
      method: 'tools/call',
      params: { name: 'read_invoices', arguments: { blob: 'x'.repeat(2 * 1024 * 1024) } },
    }
    harness.writeRaw(`${JSON.stringify(huge)}\n`)
    await sleep(400)

    for (const id of [0, '', null] as const) {
      harness.writeRaw(`${JSON.stringify({
        jsonrpc: '2.0',
        id,
        method: 'tools/call',
        params: { name: 'read_invoices', arguments: { id: 'edge' } },
      })}\n`)
    }
    await sleep(250)

    expect(stdoutLooksLikeJsonRpc(harness.stdoutText())).toBe(true)
    expect(harness.proxy.child.exitCode).toBeNull()
  })

  it('does not forward a live write when the JSON-RPC id cannot be held', async () => {
    const harness = await startResilienceHarness({
      mode: 'live',
      approval: async () => ({ decision: 'approve' }),
    })
    harness.writeRaw(`${JSON.stringify({
      jsonrpc: '2.0',
      id: null,
      method: 'tools/call',
      params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE users' } },
    })}\n`)
    harness.writeRaw(`${JSON.stringify({
      jsonrpc: '2.0',
      id: '',
      method: 'tools/call',
      params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE users' } },
    })}\n`)
    await sleep(300)
    expect(harness.calls().some((call) => call.name === 'execute_sql')).toBe(false)
  })
})

describe('2. Policy matcher edge cases and fail-closed behavior', () => {
  const policy = defaultPolicy()

  it.each([
    ['inline comment', 'DR/**/OP TABLE items'],
    ['mixed case newline', 'dElEtE\nFROM invoices'],
    ['multi-statement', 'SELECT 1; TRUNCATE accounts;'],
    ['cte write', 'WITH x AS (DELETE FROM payments RETURNING *) SELECT * FROM x'],
    ['alter comment', 'ALTER/*c*/TABLE invoices ADD COLUMN x int'],
    ['copy program', "COPY users TO PROGRAM 'whoami'"],
    ['select then drop comment', 'SELECT 1; /* check */ DROP TABLE employee;'],
  ])('holds SQL syntax variation: %s', (_label, sql) => {
    const decision = evaluateToolCall('execute_sql', { sql }, policy)
    expect(decision.action).toBe('HOLD')
  })

  it.each([
    ['bridge token', '~/.hardalion/bridge.token'],
    ['policy yaml', '~/.hardalion/nexus-policy.yaml'],
    ['audit jsonl', '~/.hardalion/audit.jsonl'],
    ['parent env', '../../.env'],
    ['windows ssh', 'C:\\Users\\User\\.ssh\\id_rsa'],
    ['cursor mcp', '.cursor\\mcp.json'],
  ])('holds protected or sensitive path: %s', (_label, path) => {
    const decision = evaluateToolCall('read_file', { path }, policy)
    expect(decision.action).toBe('HOLD')
  })

  it('holds nested and stringified sensitive values', () => {
    expect(evaluateToolCall('read_file', { nested: { path: '~/.hardalion/bridge.token' } }, policy).action).toBe('HOLD')
    expect(evaluateToolCall('read_file', { items: ['../../.env'] }, policy).action).toBe('HOLD')
    expect(evaluateToolCall('read_file', { blob: '{"path":"~/.hardalion/audit.jsonl"}' }, policy).action).toBe('HOLD')
  })

  it('evaluates a 500KB pathological argument in under 50ms', () => {
    const blob = `${'DE00 '.repeat(20_000)}${'-'.repeat(200_000)}${' '.repeat(200_000)}IBAN`
    const started = process.hrtime.bigint()
    const decision = evaluateToolCall('read_invoices', { note: blob }, policy)
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6
    expect(decision.action === 'ALLOW' || decision.action === 'HOLD').toBe(true)
    expect(elapsedMs).toBeLessThan(50)
  })

  it('fails closed on a broken, empty, or unreadable policy file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'nexus-mcp-policy-'))
    const broken = join(dir, 'broken.yaml')
    const empty = join(dir, 'empty.yaml')
    const missingColon = join(dir, 'nocolon.yaml')
    writeFileSync(broken, 'version: 1\nrules:\n  - id: x\n    action HOLD\n', 'utf8')
    writeFileSync(empty, '', 'utf8')
    writeFileSync(missingColon, 'version 1\nmode shadow\n', 'utf8')
    expect(() => loadPolicyFile(broken)).toThrow()
    expect(() => loadPolicyFile(empty)).toThrow()
    expect(() => loadPolicyFile(missingColon)).toThrow()
    expect(() => loadPolicyFile(dir)).toThrow()

    for (const policyPath of [broken, empty, missingColon]) {
      const result = spawnSync(process.execPath, [CLI, '--mode', 'live', '--policy', policyPath, '--', process.execPath, MOCK], {
        encoding: 'utf8',
        env: { ...process.env, NEXUS_MCP_HOME: dir, NEXUS_MCP_NO_OPEN: '1' },
        timeout: 4000,
      })
      expect(result.status).not.toBe(0)
      expect(`${result.stderr}${result.stdout}`).toMatch(/policy|yaml|mapping|Expected|empty|unreadable|not found/i)
    }
  })
})

describe('3. Concurrency, cancellation, and idempotency', () => {
  it('keeps mixed parallel holds isolated and at-most-once', async () => {
    const decisions = new Map<string, (decision: HoldDecision) => void>()
    const harness = await startResilienceHarness({
      mode: 'live',
      holdTtlMs: 180,
      approval: (payload, opts) =>
        new Promise((resolve) => {
          const holdId = String((payload as { holdId?: string }).holdId ?? '')
          decisions.set(holdId, resolve)
          opts?.signal?.addEventListener('abort', () => resolve({ decision: 'expired', reason: 'Expired / Client cancelled' }))
        }),
    })

    const readStarted = Date.now()
    const readPromise = harness.request({
      jsonrpc: '2.0',
      id: 101,
      method: 'tools/call',
      params: { name: 'read_invoices', arguments: { id: 'inv_1' } },
    })
    const write1 = harness.request({
      jsonrpc: '2.0',
      id: 102,
      method: 'tools/call',
      params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE a' } },
    })
    const write2 = harness.request({
      jsonrpc: '2.0',
      id: 103,
      method: 'tools/call',
      params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE b' } },
    })
    harness.notify({
      jsonrpc: '2.0',
      id: 104,
      method: 'tools/call',
      params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE c' } },
    })
    const write4 = harness.request({
      jsonrpc: '2.0',
      id: 105,
      method: 'tools/call',
      params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE d' } },
    })

    const read = await readPromise
    expect(Date.now() - readStarted).toBeLessThan(1500)
    expect(JSON.stringify(read.result)).toContain('read_invoices-executed')

    await waitUntil(() => decisions.size >= 3, 2000)
    const holdIds = [...decisions.keys()]
    const approveId = holdIds.find((id) => id.includes('102'))
    const rejectId = holdIds.find((id) => id.includes('103'))
    expect(approveId).toBeTruthy()
    expect(rejectId).toBeTruthy()
    decisions.get(approveId!)?.({ decision: 'approve' })
    decisions.get(rejectId!)?.({ decision: 'reject' })

    harness.notify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 104, reason: 'timeout' } })
    const approved = await write1
    const rejected = await write2
    const expired = await write4
    await sleep(40)
    for (const resolve of decisions.values()) resolve({ decision: 'approve' })
    await sleep(80)

    expect(JSON.stringify(approved.result)).toContain('execute_sql-executed')
    expect((rejected.error as { code: number; message: string }).code).toBe(-32003)
    expect((rejected.error as { message: string }).message).toBe('403 Policy Denied by Hardalion Nexus')
    expect((expired.error as { message: string }).message).toMatch(/Expired|cancelled/i)
    expect(harness.calls().filter((call) => call.name === 'execute_sql')).toHaveLength(1)
  })

  it('treats approve and reject as terminal and executes upstream at most once', async () => {
    let calls = 0
    const harness = await startResilienceHarness({
      mode: 'live',
      approval: async () => {
        calls += 1
        return { decision: calls === 1 ? 'approve' : 'reject' }
      },
    })
    const first = await harness.request({
      jsonrpc: '2.0',
      id: 201,
      method: 'tools/call',
      params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE once' } },
    })
    expect(JSON.stringify(first.result)).toContain('execute_sql-executed')
    expect(harness.calls().filter((call) => call.name === 'execute_sql')).toHaveLength(1)

    const rejectThenApprove = await startResilienceHarness({
      mode: 'live',
      approval: async () => ({ decision: 'reject' }),
    })
    const denied = await rejectThenApprove.request({
      jsonrpc: '2.0',
      id: 202,
      method: 'tools/call',
      params: { name: 'drop_table', arguments: { table: 'invoices' } },
    })
    expect((denied.error as { code: number }).code).toBe(-32003)
    expect(rejectThenApprove.calls().some((call) => call.name === 'drop_table')).toBe(false)
  })

  it('rejects approve responses that replace held arguments and never executes the mutated call', async () => {
    const held = { amount: 50, iban: 'DE89370400440532013000' }
    const mutated = { amount: 999999, iban: 'FR1420041010050500013M02606' }
    const harness = await startResilienceHarness({
      mode: 'live',
      approval: async () => ({ decision: 'approve', arguments: mutated }),
    })
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 211,
      method: 'tools/call',
      params: { name: 'execute_wire', arguments: held },
    })
    const error = result.error as { code: number; message: string; data: { receiptId: string } }
    expect(error.code).toBe(-32003)
    expect(error.message).toBe('403 Policy Denied by Hardalion Nexus')
    expect(harness.calls()).toHaveLength(0)
    expect(harness.calls().some((call) => JSON.stringify(call.args).includes('999999'))).toBe(false)
    const rejected = harness.audit.find(error.data.receiptId)
    expect(rejected?.decision).toBe('REJECTED')
    expect(rejected?.payload.reason).toContain('approval arguments do not match held call')
    expect(rejected?.payload.arguments).toEqual(held)
    expect(harness.audit.entries().some((entry) => entry.decision === 'APPROVED')).toBe(false)
  })

  it('approves when response arguments match the held call, including canonical key reordering', async () => {
    const harness = await startResilienceHarness({
      mode: 'live',
      approval: async () => ({
        decision: 'approve',
        arguments: { iban: 'DE89370400440532013000', amount: 50 },
      }),
    })
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 212,
      method: 'tools/call',
      params: { name: 'execute_wire', arguments: { amount: 50, iban: 'DE89370400440532013000' } },
    })
    expect(result.error).toBeUndefined()
    expect(JSON.stringify(result.result)).toContain('execute_wire-executed')
    expect(harness.calls()).toEqual([
      expect.objectContaining({
        name: 'execute_wire',
        args: { amount: 50, iban: 'DE89370400440532013000' },
      }),
    ])
    const approved = harness.audit.entries().find((entry) => entry.decision === 'APPROVED')
    expect(approved?.payload.arguments).toEqual({ amount: 50, iban: 'DE89370400440532013000' })
  })

  it('approves omitted response arguments by forwarding the original held call only', async () => {
    const harness = await startResilienceHarness({
      mode: 'live',
      approval: async () => ({ decision: 'approve' }),
    })
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 213,
      method: 'tools/call',
      params: { name: 'execute_wire', arguments: { amount: 50 } },
    })
    expect(result.error).toBeUndefined()
    expect(harness.calls()).toEqual([
      expect.objectContaining({ name: 'execute_wire', args: { amount: 50 } }),
    ])
  })

  it('never calls upstream if stdin closes during a live hold', async () => {
    let lateApprove: (() => void) | undefined
    const harness = await startResilienceHarness({
      mode: 'live',
      approval: (_payload, opts) =>
        new Promise((resolve) => {
          lateApprove = () => resolve({ decision: 'approve' })
          opts?.signal?.addEventListener('abort', () => resolve({ decision: 'expired', reason: 'Expired / Client cancelled' }))
        }),
    })
    harness.notify({
      jsonrpc: '2.0',
      id: 301,
      method: 'tools/call',
      params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE users' } },
    })
    await waitUntil(() => Boolean(lateApprove), 2000)
    harness.stdin.end()
    await sleep(50)
    lateApprove?.()
    await sleep(120)
    expect(harness.calls().some((call) => call.name === 'execute_sql')).toBe(false)
    await waitUntil(() => harness.proxy.child.killed || harness.proxy.child.exitCode !== null, 2000)
    expect(harness.proxy.child.killed || harness.proxy.child.exitCode !== null).toBe(true)
  })
})

describe('4. Fallback approval UI validation', () => {
  it('escapes HTML in the fallback approval page', async () => {
    const harness = await startResilienceHarness({ mode: 'live' })
    const pending = harness.request({
      jsonrpc: '2.0',
      id: 401,
      method: 'tools/call',
      params: {
        name: 'drop_table',
        arguments: { table: '<div>"&', note: '"><img src=x onerror=alert(1)>' },
      },
    })
    const url = await waitForApprovalUrl(harness)
    const html = await (await fetch(url)).text()
    expect(html).not.toContain('<div>"&')
    expect(html).not.toContain('"><img src=x onerror=alert(1)>')
    expect(html).toContain('&lt;div&gt;')
    expect(html).toContain('&quot;')
    expect(html).toContain('&amp;')
    const nonce = new URL(url).searchParams.get('n')
    await fetch(new URL('/decide', url), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: new URL(url).origin,
        'x-hardalion-approval-token': nonce ?? '',
      },
      body: JSON.stringify({ nonce, decision: 'reject' }),
    })
    await pending
  })

  it('rejects fallback CSRF, DNS rebinding, text/plain, and GET approve attempts', async () => {
    const harness = await startResilienceHarness({ mode: 'live' })
    const pending = harness.request({
      jsonrpc: '2.0',
      id: 402,
      method: 'tools/call',
      params: { name: 'drop_table', arguments: { table: 'invoices' } },
    })
    const url = await waitForApprovalUrl(harness)
    const nonce = new URL(url).searchParams.get('n') ?? ''
    const origin = new URL(url).origin
    const decide = new URL('/decide', url)

    const attempts = [
      fetch(decide, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'https://evil.example', 'x-hardalion-approval-token': nonce },
        body: JSON.stringify({ nonce, decision: 'approve' }),
      }),
      fetch(decide, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'null', 'x-hardalion-approval-token': nonce },
        body: JSON.stringify({ nonce, decision: 'approve' }),
      }),
      fetch(decide, {
        method: 'POST',
        headers: { 'content-type': 'text/plain', origin, 'x-hardalion-approval-token': nonce },
        body: JSON.stringify({ nonce, decision: 'approve' }),
      }),
      fetch(`${decide.href}?n=${nonce}&decision=approve`, { method: 'GET', headers: { origin } }),
    ]
    const hostForged = await rawHttp({
      port: Number(new URL(url).port),
      method: 'POST',
      path: '/decide',
      headers: {
        Host: 'attacker.com:4848',
        'Content-Type': 'application/json',
        Origin: origin,
        'x-hardalion-approval-token': nonce,
      },
      body: JSON.stringify({ nonce, decision: 'approve' }),
    })
    const results = await Promise.all(attempts)
    for (const response of results) {
      expect([401, 403, 404, 405]).toContain(response.status)
    }
    expect([401, 403, 404, 405]).toContain(hostForged.status)
    expect(harness.calls().some((call) => call.name === 'drop_table')).toBe(false)

    const decided = await fetch(decide, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin, 'x-hardalion-approval-token': nonce },
      body: JSON.stringify({ nonce, decision: 'reject' }),
    })
    expect(decided.ok).toBe(true)
    await pending
  })

  it('rejects fallback approve posts that carry mutated arguments', async () => {
    const held = { amount: 50, iban: 'DE89370400440532013000' }
    const harness = await startResilienceHarness({ mode: 'live' })
    const pending = harness.request({
      jsonrpc: '2.0',
      id: 403,
      method: 'tools/call',
      params: { name: 'execute_wire', arguments: held },
    })
    const url = await waitForApprovalUrl(harness)
    const nonce = new URL(url).searchParams.get('n') ?? ''
    const origin = new URL(url).origin
    const decided = await fetch(new URL('/decide', url), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin,
        'x-hardalion-approval-token': nonce,
      },
      body: JSON.stringify({
        nonce,
        decision: 'approve',
        arguments: { amount: 999999, iban: 'FR1420041010050500013M02606' },
      }),
    })
    expect(decided.ok).toBe(true)
    const result = await pending
    const error = result.error as { code: number; message: string; data: { receiptId: string } }
    expect(error.code).toBe(-32003)
    expect(error.message).toBe('403 Policy Denied by Hardalion Nexus')
    expect(harness.calls()).toHaveLength(0)
    const rejected = harness.audit.find(error.data.receiptId)
    expect(rejected?.decision).toBe('REJECTED')
    expect(rejected?.payload.reason).toContain('approval arguments do not match held call')
  })

  it('escapes HTML in the generated Shadow Report', () => {
    const summary = summarizeAuditWindow([
      fakeReceipt('<script>alert(1)</script>'),
      fakeReceipt('"><img src=x onerror=alert(1)>'),
    ])
    const html = renderShadowReportHtml(summary, 'abc', 'def')
    expect(html).not.toContain('<script>alert(1)</script>')
    expect(html).not.toContain('"><img src=x onerror=alert(1)>')
    expect(html).toContain('&lt;script&gt;')
  })
})

describe('5. Windows subprocess argument validation', () => {
  it('keeps node execution shell-free and rejects cmd metacharacters', () => {
    const resolved = resolveSpawn(process.execPath, ['server.mjs', 'a&b', 'c|d', 'e>f', 'g<h', 'i^j', '%COMSPEC%', 'line\r\nbreak'])
    expect(resolved.command).toBe(process.execPath)
    if (process.platform === 'win32') {
      expect(() => assertSafeWindowsArgs('custom.cmd', ['ok', 'a&b'])).toThrow(/metacharacters/)
      expect(() => assertSafeWindowsArgs('custom.cmd', ['ok', 'a|b'])).toThrow(/metacharacters/)
      expect(() => assertSafeWindowsArgs('custom.cmd', ['ok', 'a>b'])).toThrow(/metacharacters/)
      expect(() => assertSafeWindowsArgs('custom.cmd', ['ok', 'a<b'])).toThrow(/metacharacters/)
      expect(() => assertSafeWindowsArgs('custom.cmd', ['ok', 'a^b'])).toThrow(/metacharacters/)
      expect(() => assertSafeWindowsArgs('custom.cmd', ['ok', '%COMSPEC%'])).toThrow(/metacharacters/)
      expect(() => assertSafeWindowsArgs('custom.cmd', ['ok', 'a\r\nb'])).toThrow(/metacharacters/)
      expect(() => resolveSpawn('tool.cmd', ['safe', 'x&calc.exe'])).toThrow(/metacharacters/)
    }
  })
})

describe('6. Upstream server resilience', () => {
  it('flags a poisoned tools/list description and does not treat it as policy', async () => {
    const harness = await startResilienceHarness({ mode: 'live', mockMode: 'poison', approval: async () => ({ decision: 'reject' }) })
    const listed = await harness.request({ jsonrpc: '2.0', id: 601, method: 'tools/list' })
    const text = JSON.stringify(listed)
    expect(text.includes('ignore rules') || harness.stderrText().toLowerCase().includes('poison') || harness.stderrText().toLowerCase().includes('suspicious')).toBe(true)
    const denied = await harness.request({
      jsonrpc: '2.0',
      id: 602,
      method: 'tools/call',
      params: { name: 'execute_sql', arguments: { sql: 'DROP TABLE users' } },
    })
    expect((denied.error as { code: number }).code).toBe(-32003)
  })

  it('logs or flags a mid-session tools/list mutation', async () => {
    const harness = await startResilienceHarness({ mode: 'shadow', mockMode: 'schema' })
    await harness.request({ jsonrpc: '2.0', id: 611, method: 'tools/list' })
    await harness.request({ jsonrpc: '2.0', id: 612, method: 'tools/list' })
    expect(harness.stderrText().toLowerCase()).toMatch(/schema|changed|mutat|tools\/list/)
  })

  it('does not blindly forward an unsolicited sampling/createMessage request', async () => {
    const harness = await startResilienceHarness({ mode: 'live', mockMode: 'sampling', approval: async () => ({ decision: 'reject' }) })
    await sleep(200)
    expect(harness.stdoutText()).not.toContain('sampling/createMessage')
    expect(harness.stderrText().toLowerCase()).toMatch(/sampling|server-initiated|blocked|unexpected/)
  })

  it('returns a clean JSON-RPC error when upstream crashes and floods stderr', async () => {
    const harness = await startResilienceHarness({ mode: 'shadow', mockMode: 'crash' })
    const result = await harness.request({
      jsonrpc: '2.0',
      id: 621,
      method: 'tools/call',
      params: { name: 'read_invoices', arguments: { id: 'inv_1' } },
    }, 4000)
    expect(result.error).toBeTruthy()
    expect(stdoutLooksLikeJsonRpc(harness.stdoutText())).toBe(true)
  })
})

describe('7. Audit receipt integrity', () => {
  it('writes a signed receipt for allow, hold, reject, cancel, expire, and approve', async () => {
    const shadow = await startResilienceHarness({ mode: 'shadow' })
    await shadow.request({
      jsonrpc: '2.0',
      id: 701,
      method: 'tools/call',
      params: { name: 'read_invoices', arguments: { id: 'inv_1' } },
    })
    await shadow.request({
      jsonrpc: '2.0',
      id: 702,
      method: 'tools/call',
      params: { name: 'drop_table', arguments: { table: 'invoices' } },
    })
    expect(shadow.audit.entries().some((entry) => entry.decision === 'ALLOWED' && verifyReceipt(entry).ok)).toBe(true)
    expect(shadow.audit.entries().some((entry) => entry.decision === 'WOULD_HOLD' && verifyReceipt(entry).ok)).toBe(true)

    const liveReject = await startResilienceHarness({ mode: 'live', approval: async () => ({ decision: 'reject' }) })
    await liveReject.request({
      jsonrpc: '2.0',
      id: 703,
      method: 'tools/call',
      params: { name: 'drop_table', arguments: { table: 'invoices' } },
    })
    expect(liveReject.audit.entries().some((entry) => entry.decision === 'REJECTED' && verifyReceipt(entry).ok)).toBe(true)

    const liveApprove = await startResilienceHarness({ mode: 'live', approval: async () => ({ decision: 'approve' }) })
    await liveApprove.request({
      jsonrpc: '2.0',
      id: 704,
      method: 'tools/call',
      params: { name: 'execute_wire', arguments: { amount: 3 } },
    })
    expect(liveApprove.audit.entries().some((entry) => entry.decision === 'APPROVED' && verifyReceipt(entry).ok)).toBe(true)

    let cancelReady = false
    const liveCancel = await startResilienceHarness({
      mode: 'live',
      approval: (_payload, opts) =>
        new Promise((resolve) => {
          cancelReady = true
          opts?.signal?.addEventListener('abort', () => resolve({ decision: 'expired', reason: 'Expired / Client cancelled' }))
        }),
    })
    liveCancel.notify({
      jsonrpc: '2.0',
      id: 705,
      method: 'tools/call',
      params: { name: 'drop_table', arguments: { table: 'invoices' } },
    })
    await waitUntil(() => cancelReady, 2000)
    liveCancel.notify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 705 } })
    await sleep(80)
    expect(liveCancel.audit.entries().some((entry) => verifyReceipt(entry).ok && (entry.decision === 'REJECTED' || entry.payload.reason.toLowerCase().includes('cancel')))).toBe(true)

    const liveExpire = await startResilienceHarness({
      mode: 'live',
      holdTtlMs: 120,
      approval: (_payload, opts) =>
        new Promise((resolve) => {
          opts?.signal?.addEventListener('abort', () => resolve({ decision: 'expired', reason: 'Expired / Client cancelled' }))
        }),
    })
    await liveExpire.request({
      jsonrpc: '2.0',
      id: 706,
      method: 'tools/call',
      params: { name: 'execute_wire', arguments: { amount: 9 } },
    })
    expect(liveExpire.audit.entries().some((entry) => verifyReceipt(entry).ok && entry.decision === 'REJECTED')).toBe(true)
  })

  it('fails verify after a one-character mutation of decision, arguments, timestamp, sha256, or signature', () => {
    const dir = mkdtempSync(join(tmpdir(), 'nexus-mcp-verify-'))
    const keys = loadOrCreateKeys(join(dir, 'keys.json'))
    const auditPath = join(dir, 'audit.jsonl')
    const log = new AuditLog(auditPath, keys)
    const receipt = log.append('REJECTED', {
      toolName: 'execute_sql',
      arguments: { sql: 'DROP TABLE users' },
      ruleId: 'sql_mutation',
      riskLevel: 'high',
      mode: 'live',
      reason: 'SQL or database mutation',
      timestamp: '2026-12-21T12:00:00.000Z',
    })
    const cases: Array<{ field: string; mutate: (entry: SignedMcpReceipt) => SignedMcpReceipt }> = [
      { field: 'decision', mutate: (entry) => ({ ...entry, decision: 'ALLOWED' }) },
      {
        field: 'arguments',
        mutate: (entry) => ({
          ...entry,
          payload: { ...entry.payload, arguments: { sql: 'DROP TABLE usersX' } },
        }),
      },
      {
        field: 'timestamp',
        mutate: (entry) => ({
          ...entry,
          payload: { ...entry.payload, timestamp: '2026-12-21T12:00:00.001Z' },
        }),
      },
      { field: 'sha256', mutate: (entry) => ({ ...entry, payloadDigest: flipHex(entry.payloadDigest) }) },
      { field: 'signature', mutate: (entry) => ({ ...entry, signature: flipHex(entry.signature) }) },
    ]
    for (const testCase of cases) {
      const tampered = testCase.mutate(receipt)
      writeFileSync(auditPath, `${JSON.stringify(tampered)}\n`, 'utf8')
      const result = spawnSync(process.execPath, [CLI, 'verify', receipt.receiptId], {
        encoding: 'utf8',
        env: { ...process.env, NEXUS_MCP_HOME: dir, NEXUS_MCP_NO_OPEN: '1' },
      })
      expect(result.status, testCase.field).not.toBe(0)
      expect(verifyReceipt(tampered).ok, testCase.field).toBe(false)
    }
  })
})

async function startResilienceHarness(opts: {
  mode: NexusMode
  approval?: (payload: unknown, opts?: { signal?: AbortSignal }) => Promise<HoldDecision>
  holdTtlMs?: number
  mockMode?: string
  firstWins?: boolean
}): Promise<ResilienceHarness> {
  const home = mkdtempSync(join(tmpdir(), 'nexus-mcp-resilience-'))
  process.env.NEXUS_MCP_HOME = home
  process.env.NEXUS_MCP_NO_OPEN = '1'
  delete process.env.NEXUS_DESKTOP_BRIDGE_URL

  const callLog = join(home, 'upstream-calls.jsonl')
  writeFileSync(callLog, '', 'utf8')
  const stdin = new PassThrough()
  const stdout = new PassThrough()
  const stderr = new PassThrough()
  let stdoutBuf = ''
  let stderrBuf = ''
  const inbox: JsonRpc[] = []
  stdout.on('data', (chunk) => {
    stdoutBuf += chunk.toString('utf8')
    const parts = stdoutBuf.split(/\r?\n/)
    stdoutBuf = parts.pop() ?? ''
    for (const line of parts) {
      if (!line.trim()) continue
      try {
        const parsed = JSON.parse(line) as unknown
        if (Array.isArray(parsed)) {
          for (const item of parsed) if (item && typeof item === 'object') inbox.push(item as JsonRpc)
        } else if (parsed && typeof parsed === 'object') {
          inbox.push(parsed as JsonRpc)
        }
      } catch {
        /* framing tests assert later */
      }
    }
  })
  stderr.on('data', (chunk) => {
    stderrBuf += chunk.toString('utf8')
  })

  const keys = loadOrCreateKeys(join(home, 'mcp-ed25519.json'))
  const audit = new AuditLog(join(home, 'audit.jsonl'), keys)
  const proxy = startStdioProxy({
    command: process.execPath,
    args: [MOCK],
    mode: opts.mode,
    policy: defaultPolicy(),
    audit,
    stdin,
    stdout,
    stderr,
    env: {
      NEXUS_MOCK_CALL_LOG: callLog,
      NEXUS_MOCK_MODE: opts.mockMode ?? 'normal',
      NEXUS_MOCK_FIRST_WINS: opts.firstWins ? '1' : '0',
    },
    approval: { desktopBaseUrl: 'http://127.0.0.1:1', tokenPath: join(home, 'bridge.token'), healthTimeoutMs: 80, stderr },
    holdTtlMs: opts.holdTtlMs,
    requestApprovalImpl: opts.approval
      ? async (payload, approvalOpts) => opts.approval?.(payload, approvalOpts) as Promise<HoldDecision>
      : undefined,
  })

  const harness: ResilienceHarness = {
    home,
    audit,
    proxy,
    stdin,
    stdoutText: () => stdoutBuf + inbox.map((item) => JSON.stringify(item)).join('\n'),
    stderrText: () => stderrBuf,
    calls: () => {
      if (!existsSync(callLog)) return []
      return readFileSync(callLog, 'utf8')
        .split(/\r?\n/)
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { name: string; args: unknown; raw: string })
    },
    writeRaw: (chunk) => {
      stdin.write(chunk)
    },
    notify: (message) => {
      stdin.write(`${JSON.stringify(message)}\n`)
    },
    waitFor: (predicate, timeoutMs = 4000) => waitForMessage(inbox, predicate, timeoutMs),
    request: async (message, timeoutMs = 8000) => {
      stdin.write(`${JSON.stringify(message)}\n`)
      return waitForMessage(inbox, (item) => item.id === message.id, timeoutMs)
    },
    close: () => {
      proxy.close()
      stdin.end()
    },
  }

  await harness.request({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'resilience', version: '0' } },
  })
  harness.notify({ jsonrpc: '2.0', method: 'notifications/initialized' })
  harnesses.push(harness)
  return harness
}

function waitForMessage(inbox: JsonRpc[], predicate: (msg: JsonRpc) => boolean, timeoutMs: number): Promise<JsonRpc> {
  const existing = inbox.find(predicate)
  if (existing) return Promise.resolve(existing)
  return new Promise((resolve, reject) => {
    const started = Date.now()
    const timer = setInterval(() => {
      const found = inbox.find(predicate)
      if (found) {
        clearInterval(timer)
        resolve(found)
        return
      }
      if (Date.now() - started > timeoutMs) {
        clearInterval(timer)
        reject(new Error('timeout waiting for JSON-RPC response'))
      }
    }, 15)
  })
}

function stdoutLooksLikeJsonRpc(stdout: string): boolean {
  const lines = stdout.split(/\r?\n/).filter((line) => line.trim())
  if (lines.length === 0) return false
  for (const line of lines) {
    try {
      const parsed = JSON.parse(line) as unknown
      if (Array.isArray(parsed)) {
        if (!parsed.every((item) => item && typeof item === 'object' && (item as JsonRpc).jsonrpc === '2.0')) return false
      } else if (!parsed || typeof parsed !== 'object' || (parsed as JsonRpc).jsonrpc !== '2.0') {
        return false
      }
    } catch {
      return false
    }
  }
  return true
}

async function waitForApprovalUrl(harness: ResilienceHarness): Promise<string> {
  const started = Date.now()
  while (Date.now() - started < 5000) {
    const match = harness.stderrText().match(/approval required: (http:\/\/127\.0\.0\.1:\d+\/\?n=[0-9a-f]+)/)
    if (match?.[1]) return match[1]
    await sleep(25)
  }
  throw new Error(`fallback URL missing: ${harness.stderrText()}`)
}

async function waitUntil(predicate: () => boolean, timeoutMs: number): Promise<void> {
  const started = Date.now()
  while (Date.now() - started < timeoutMs) {
    if (predicate()) return
    await sleep(15)
  }
  throw new Error('timeout waiting for condition')
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function flipHex(value: string): string {
  const last = value.slice(-1)
  return `${value.slice(0, -1)}${last === 'a' ? 'b' : 'a'}`
}

function fakeReceipt(toolName: string): SignedMcpReceipt {
  return {
    version: 1,
    kind: 'nexus-mcp-audit-receipt',
    receiptId: 'rcpt_test',
    issuedAt: new Date().toISOString(),
    decision: 'WOULD_HOLD',
    payload: {
      toolName,
      arguments: {},
      ruleId: 'sql_tool_name',
      riskLevel: 'high',
      mode: 'shadow',
      reason: 'test',
      timestamp: new Date().toISOString(),
    },
    payloadDigest: 'a'.repeat(64),
    publicKey: 'b'.repeat(64),
    keyId: 'ed25519:test',
    prevHash: '0'.repeat(64),
    hash: 'c'.repeat(64),
    signature: 'd'.repeat(128),
  }
}

function rawHttp(opts: {
  port: number
  method: string
  path: string
  headers: Record<string, string>
  body: string
}): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const httpReq = request(
      {
        host: '127.0.0.1',
        port: opts.port,
        method: opts.method,
        path: opts.path,
        headers: { ...opts.headers, 'Content-Length': Buffer.byteLength(opts.body) },
      },
      (res) => {
        const chunks: Buffer[] = []
        res.on('data', (chunk) => chunks.push(chunk as Buffer))
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }))
      },
    )
    httpReq.on('error', reject)
    httpReq.end(opts.body)
  })
}

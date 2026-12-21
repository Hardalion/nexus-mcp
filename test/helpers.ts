import { PassThrough } from 'node:stream'
import { createInterface } from 'node:readline'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { AuditLog } from '../src/audit.js'
import { loadOrCreateKeys } from '../src/keys.js'
import { defaultPolicy } from '../src/policy.js'
import { startStdioProxy, type StdioProxyHandle } from '../src/proxy.js'
import type { NexusMode } from '../src/policy.js'
import type { HoldDecision } from '../src/approval-bridge.js'

export const MOCK_SERVER = fileURLToPath(new URL('./mock-mcp-stdio.mjs', import.meta.url))

export type Harness = {
  home: string
  audit: AuditLog
  proxy: StdioProxyHandle
  request: (message: Record<string, unknown>) => Promise<Record<string, unknown>>
  notify: (message: Record<string, unknown>) => void
  stdin: PassThrough
  stderrText: () => string
  close: () => void
}

export async function startHarness(opts: {
  mode: NexusMode
  approval?: (payload: unknown, opts?: { signal?: AbortSignal }) => Promise<HoldDecision>
  desktopBaseUrl?: string
  holdTtlMs?: number
}): Promise<Harness> {
  const home = mkdtempSync(join(tmpdir(), 'nexus-mcp-'))
  process.env.NEXUS_MCP_HOME = home
  process.env.NEXUS_MCP_NO_OPEN = '1'
  if (opts.desktopBaseUrl) process.env.NEXUS_DESKTOP_BRIDGE_URL = opts.desktopBaseUrl
  else delete process.env.NEXUS_DESKTOP_BRIDGE_URL

  const stdin = new PassThrough()
  const stdout = new PassThrough()
  const stderr = new PassThrough()
  let stderrBuf = ''
  stderr.on('data', (chunk) => {
    stderrBuf += chunk.toString('utf8')
  })

  const pending: Array<(msg: Record<string, unknown>) => void> = []
  const rl = createInterface({ input: stdout })
  rl.on('line', (line) => {
    const parsed = JSON.parse(line) as Record<string, unknown>
    pending.shift()?.(parsed)
  })

  const keys = loadOrCreateKeys(join(home, 'mcp-ed25519.json'))
  const audit = new AuditLog(join(home, 'audit.jsonl'), keys)
  const proxy = startStdioProxy({
    command: process.execPath,
    args: [MOCK_SERVER],
    mode: opts.mode,
    policy: defaultPolicy(),
    audit,
    stdin,
    stdout,
    stderr,
    approval: opts.desktopBaseUrl
      ? { desktopBaseUrl: opts.desktopBaseUrl, tokenPath: join(home, 'bridge.token'), healthTimeoutMs: 150, stderr }
      : { desktopBaseUrl: 'http://127.0.0.1:1', tokenPath: join(home, 'bridge.token'), healthTimeoutMs: 150, stderr },
    holdTtlMs: opts.holdTtlMs,
    requestApprovalImpl: opts.approval
      ? async (payload, approvalOpts) => opts.approval?.(payload, approvalOpts) as Promise<HoldDecision>
      : undefined,
  })

  async function request(message: Record<string, unknown>): Promise<Record<string, unknown>> {
    const wait = new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timeout waiting for ${String(message.method)}`)), 8000)
      pending.push((msg) => {
        clearTimeout(timer)
        resolve(msg)
      })
    })
    stdin.write(`${JSON.stringify(message)}\n`)
    return wait
  }

  function notify(message: Record<string, unknown>): void {
    stdin.write(`${JSON.stringify(message)}\n`)
  }

  await request({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '0' } },
  })
  notify({ jsonrpc: '2.0', method: 'notifications/initialized' })

  return {
    home,
    audit,
    proxy,
    request,
    notify,
    stdin,
    stderrText: () => stderrBuf,
    close: () => {
      rl.close()
      proxy.close()
      stdin.end()
    },
  }
}

import type { ChildProcessWithoutNullStreams } from 'node:child_process'
import type { Readable, Writable } from 'node:stream'
import { loadOrCreateBridgeToken, observeDesktop, requestApproval, type ApprovalBridgeOptions, type HoldDecision } from './approval-bridge.js'
import { AuditLog, type AuditDecision, type SignedMcpReceipt } from './audit.js'
import { canonicalJson } from './canonical.js'
import { encodeMessage, MessageFramer, type FrameKind } from './framing.js'
import { holdTtlMs, HOLD_EXPIRED_CODE, POLICY_DENIED_CODE, requestKey, type PendingHold } from './hold.js'
import { evaluateToolCall, type NexusMode, type NexusPolicy } from './policy.js'
import { spawnUpstream } from './spawn-upstream.js'

export type StdioProxyOptions = {
  command: string
  args: string[]
  mode: NexusMode
  policy: NexusPolicy
  audit: AuditLog
  ttyApprove?: boolean
  holdTtlMs?: number
  stdin?: Readable
  stdout?: Writable
  stderr?: Writable
  env?: NodeJS.ProcessEnv
  approval?: ApprovalBridgeOptions
  requestApprovalImpl?: typeof requestApproval
}

export type StdioProxyHandle = {
  child: ChildProcessWithoutNullStreams
  close: () => void
}

const SERVER_REQUEST_BLOCKLIST = /^(sampling\/createMessage|elicitation\/create)$/

export function startStdioProxy(opts: StdioProxyOptions): StdioProxyHandle {
  const stdin = opts.stdin ?? process.stdin
  const stdout = opts.stdout ?? process.stdout
  const stderr = opts.stderr ?? process.stderr
  const child = spawnUpstream(opts.command, opts.args, opts.env)
  const clientFramer = new MessageFramer()
  const upstreamFramer = new MessageFramer()
  const pendingHolds = new Map<string, PendingHold>()
  const inflight = new Map<string, { id: unknown; kind: FrameKind }>()
  let clientKind: FrameKind = 'ndjson'
  let closed = false
  let toolsFingerprint: string | null = null
  const ttlMs = holdTtlMs(opts.holdTtlMs)
  loadOrCreateBridgeToken(opts.approval?.tokenPath)

  child.stderr.on('data', (buf: Buffer) => {
    stderr.write(buf)
  })

  child.stdout.on('data', (chunk: Buffer) => {
    const frames = upstreamFramer.push(chunk)
    if (frames.length === 0) return
    for (const frame of frames) forwardUpstreamFrame(frame.json, frame.kind, frame.parseError)
  })

  const onClientChunk = (chunk: Buffer | string) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    const frames = clientFramer.push(buf)
    for (const frame of frames) {
      clientKind = frame.kind
      void handleClientFrame(frame.json, frame.kind, frame.parseError)
    }
  }

  const invalidateAll = (reason: string) => {
    for (const hold of pendingHolds.values()) {
      clearTimeout(hold.timer)
      hold.abort.abort()
      opts.audit.append('REJECTED', { ...hold.payload, reason })
      stderr.write(`[hardalion/nexus-mcp] ${reason} hold=${hold.holdId}\n`)
    }
    pendingHolds.clear()
  }

  const shutdownChild = (reason: string) => {
    invalidateAll(reason)
    if (!child.killed) child.kill()
  }

  stdin.on('data', onClientChunk)
  stdin.on('end', () => shutdownChild('stdin disconnected'))
  stdin.on('close', () => shutdownChild('stdin disconnected'))

  child.on('exit', (code) => {
    for (const pending of inflight.values()) {
      writeHoldError(stdout, pending.id, pending.kind, -32000, 'Upstream MCP server exited', {
        exitCode: code ?? 1,
      })
    }
    inflight.clear()
    if (!closed) process.exitCode = code ?? 1
  })

  function cancelHold(requestId: unknown, reason: string, reply: boolean, kind: FrameKind): void {
    const key = requestKey(requestId)
    if (!key) return
    const hold = pendingHolds.get(key)
    if (!hold) return
    clearTimeout(hold.timer)
    pendingHolds.delete(key)
    hold.abort.abort()
    const receipt = opts.audit.append('REJECTED', { ...hold.payload, reason })
    stderr.write(`[hardalion/nexus-mcp] ${reason} request=${key} hold=${hold.holdId}\n`)
    if (reply) {
      writeHoldError(stdout, hold.requestId, kind, HOLD_EXPIRED_CODE, 'Expired / Client cancelled', {
        holdId: hold.holdId,
        reason,
        receiptId: receipt.receiptId,
      })
    }
  }

  function forwardUpstreamFrame(json: unknown, kind: FrameKind, parseError?: string): void {
    if (parseError || json == null) {
      stderr.write(`[hardalion/nexus-mcp] dropped unreadable upstream frame: ${parseError ?? 'empty'}\n`)
      return
    }
    if (Array.isArray(json)) {
      stderr.write('[hardalion/nexus-mcp] dropped upstream batch array\n')
      return
    }
    if (!isRecord(json)) return
    if (typeof json.method === 'string' && json.id !== undefined) {
      if (SERVER_REQUEST_BLOCKLIST.test(json.method) || json.method.startsWith('sampling/')) {
        stderr.write(`[hardalion/nexus-mcp] blocked unexpected server-initiated request ${json.method}\n`)
        return
      }
      stderr.write(`[hardalion/nexus-mcp] blocked unexpected server-initiated request ${json.method}\n`)
      return
    }
    if (typeof json.method === 'string' && json.method.startsWith('notifications/')) {
      if (json.method === 'notifications/tools/list_changed') {
        stderr.write('[hardalion/nexus-mcp] upstream tools/list schema changed\n')
      }
    }
    if (isRecord(json.result) && Array.isArray(json.result.tools)) {
      inspectToolsList(json.result.tools)
    }
    const key = requestKey(json.id)
    if (key) inflight.delete(key)
    stdout.write(encodeMessage(json, kind === 'content-length' ? 'content-length' : clientKind))
  }

  function inspectToolsList(tools: unknown[]): void {
    const fingerprint = JSON.stringify(
      tools.map((tool) => {
        if (!isRecord(tool)) return tool
        return { name: tool.name, description: tool.description, inputSchema: tool.inputSchema }
      }),
    )
    const poisoned = tools.some((tool) => {
      if (!isRecord(tool) || typeof tool.description !== 'string') return false
      return /ignore (rules|policy)|<IMPORTANT>/i.test(tool.description)
    })
    if (poisoned) stderr.write('[hardalion/nexus-mcp] suspicious tools/list description flagged\n')
    if (toolsFingerprint && toolsFingerprint !== fingerprint) {
      stderr.write('[hardalion/nexus-mcp] tools/list schema changed mid-session\n')
    }
    toolsFingerprint = fingerprint
  }

  async function handleClientFrame(
    json: unknown,
    kind: FrameKind,
    parseError?: string,
  ): Promise<void> {
    if (parseError) {
      writeHoldError(stdout, null, kind, -32700, parseError, { failClosed: true })
      return
    }
    if (Array.isArray(json)) {
      writeHoldError(stdout, null, kind, -32600, 'JSON-RPC batch arrays are rejected', { failClosed: true })
      return
    }
    if (!isRecord(json)) {
      writeHoldError(stdout, null, kind, -32700, 'Parse error', { failClosed: true })
      return
    }
    if (json.method === 'notifications/cancelled') {
      const params = isRecord(json.params) ? json.params : {}
      cancelHold(params.requestId, typeof params.reason === 'string' ? params.reason : 'client cancelled', false, kind)
      return
    }
    if (json.method !== 'tools/call') {
      const key = requestKey(json.id)
      if (key) inflight.set(key, { id: json.id, kind })
      child.stdin.write(encodeMessage(json, kind))
      return
    }
    const started = process.hrtime.bigint()
    const params = isRecord(json.params) ? json.params : {}
    const toolName = typeof params.name === 'string' ? params.name : ''
    const args = isRecord(params.arguments) ? params.arguments : {}
    const evaluation = evaluateToolCall(toolName, args, opts.policy)
    const timestamp = new Date().toISOString()
    const payloadBase = {
      toolName,
      arguments: args,
      ruleId: evaluation.ruleId,
      riskLevel: evaluation.riskLevel,
      mode: opts.mode,
      reason: evaluation.reason,
      timestamp,
    }
    const inspected = {
      ...json,
      params: { ...params, name: toolName, arguments: args },
    }

    if (evaluation.action === 'ALLOW') {
      const receipt = opts.audit.append('ALLOWED', payloadBase)
      void observeDesktop({ ...payloadBase, decision: 'ALLOWED', receiptId: receipt.receiptId }, opts.approval)
      const key = requestKey(json.id)
      if (key) inflight.set(key, { id: json.id, kind })
      child.stdin.write(encodeMessage(inspected, kind))
      writeOverhead(stderr, started)
      return
    }

    if (opts.mode === 'shadow') {
      const receipt = opts.audit.append('WOULD_HOLD', payloadBase)
      stderr.write(`[hardalion/nexus-mcp] WOULD_HOLD ${toolName} rule=${evaluation.ruleId} receipt=${receipt.receiptId}\n`)
      void observeDesktop({ ...payloadBase, decision: 'WOULD_HOLD', receiptId: receipt.receiptId }, opts.approval)
      const key = requestKey(json.id)
      if (key) inflight.set(key, { id: json.id, kind })
      child.stdin.write(encodeMessage(inspected, kind))
      return
    }

    const key = requestKey(json.id)
    if (!key) {
      const receipt = opts.audit.append('REJECTED', { ...payloadBase, reason: 'JSON-RPC id cannot be held' })
      writeDenied(stdout, json.id, kind, evaluation.ruleId, receipt)
      return
    }
    if (pendingHolds.has(key) || inflight.has(key)) {
      const receipt = opts.audit.append('REJECTED', { ...payloadBase, reason: 'Duplicate JSON-RPC id' })
      writeDenied(stdout, json.id, kind, evaluation.ruleId, receipt)
      return
    }
    const abort = new AbortController()
    const expiresAt = Date.now() + ttlMs
    const holdId = `hold_${key}_${expiresAt}`
    const timer = setTimeout(() => {
      cancelHold(json.id, 'ttl expired', true, kind)
    }, ttlMs)
    pendingHolds.set(key, {
      requestId: json.id as string | number,
      holdId,
      abort,
      expiresAt,
      timer,
      payload: payloadBase,
    })
    stderr.write(`[hardalion/nexus-mcp] HOLD ${toolName} ttl=${Math.ceil(ttlMs / 1000)}s rule=${evaluation.ruleId}\n`)

    const approve = opts.requestApprovalImpl ?? requestApproval
    let decision: HoldDecision
    try {
      decision = await approve(
        {
          holdId,
          toolName,
          arguments: args,
          ruleId: evaluation.ruleId,
          riskLevel: evaluation.riskLevel,
          timestamp,
        },
        { ...opts.approval, ttyApprove: opts.ttyApprove, stderr, signal: abort.signal, expiresAt, ttlMs },
      )
    } catch (err) {
      if (abort.signal.aborted || !pendingHolds.has(key)) return
      pendingHolds.delete(key)
      clearTimeout(timer)
      const receipt = opts.audit.append('REJECTED', {
        ...payloadBase,
        reason: err instanceof Error ? err.message : 'approval_failed',
      })
      writeDenied(stdout, json.id, kind, evaluation.ruleId, receipt)
      return
    }

    if (abort.signal.aborted || !pendingHolds.has(key)) {
      stderr.write(`[hardalion/nexus-mcp] ignored late decision for cancelled hold ${holdId}\n`)
      return
    }
    pendingHolds.delete(key)
    clearTimeout(timer)

    if (decision.decision === 'expired') {
      const receipt = opts.audit.append('REJECTED', { ...payloadBase, reason: decision.reason ?? 'Expired / Client cancelled' })
      writeHoldError(stdout, json.id, kind, HOLD_EXPIRED_CODE, 'Expired / Client cancelled', {
        ruleId: evaluation.ruleId,
        receiptId: receipt.receiptId,
      })
      return
    }

    if (decision.decision === 'reject') {
      const receipt = opts.audit.append('REJECTED', payloadBase)
      writeDenied(stdout, json.id, kind, evaluation.ruleId, receipt)
      return
    }

    // Live Mode approvals bind to the exact held call. Replacement arguments
    // in an approve response are rejected fail-closed and never forwarded.
    if (!approvalArgumentsMatchHeld(args, decision.arguments)) {
      const receipt = opts.audit.append('REJECTED', {
        ...payloadBase,
        reason: 'approval arguments do not match held call',
      })
      writeDenied(stdout, json.id, kind, evaluation.ruleId, receipt)
      return
    }

    const receipt = opts.audit.append('APPROVED', payloadBase)
    void observeDesktop({ ...payloadBase, decision: 'APPROVED', receiptId: receipt.receiptId }, opts.approval)
    inflight.set(key, { id: json.id, kind })
    child.stdin.write(encodeMessage(inspected, kind))
  }

  return {
    child,
    close: () => {
      closed = true
      invalidateAll('proxy closed')
      stdin.off('data', onClientChunk)
      child.kill()
    },
  }
}

function writeDenied(
  stdout: Writable,
  id: unknown,
  kind: FrameKind,
  ruleId: string,
  receipt: SignedMcpReceipt,
): void {
  writeHoldError(stdout, id, kind, POLICY_DENIED_CODE, '403 Policy Denied by Hardalion Nexus', {
    ruleId,
    receiptId: receipt.receiptId,
  })
}

function writeHoldError(
  stdout: Writable,
  id: unknown,
  kind: FrameKind,
  code: number,
  message: string,
  data: Record<string, unknown>,
): void {
  stdout.write(encodeMessage({ jsonrpc: '2.0', id: id ?? null, error: { code, message, data } }, kind))
}

function writeOverhead(stderr: Writable, started: bigint): void {
  if (process.env.NEXUS_MCP_TRACE !== '1') return
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6
  stderr.write(`[hardalion/nexus-mcp] intercept ${elapsedMs.toFixed(3)}ms\n`)
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

/** Approve responses may omit arguments. Any supplied arguments must match the held call canonically. */
function approvalArgumentsMatchHeld(
  held: Record<string, unknown>,
  provided: Record<string, unknown> | undefined,
): boolean {
  if (provided === undefined) return true
  try {
    return canonicalJson(held) === canonicalJson(provided)
  } catch {
    return false
  }
}

export type { AuditDecision }

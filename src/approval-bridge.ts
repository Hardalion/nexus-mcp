import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { dirname } from 'node:path'
import { createInterface } from 'node:readline'
import { restrictToCurrentUser } from './fs-acl.js'
import { defaultBridgeTokenPath, desktopBridgeBaseUrl } from './home.js'

export type HoldPayload = {
  holdId: string
  toolName: string
  arguments: Record<string, unknown>
  ruleId: string
  riskLevel: string
  timestamp: string
}

export type HoldDecision = {
  decision: 'approve' | 'reject' | 'expired'
  arguments?: Record<string, unknown>
  reason?: string
}

export type ApprovalBridgeOptions = {
  ttyApprove?: boolean
  healthTimeoutMs?: number
  desktopBaseUrl?: string
  tokenPath?: string
  fetchImpl?: typeof fetch
  stderr?: { write: (chunk: string) => unknown }
  signal?: AbortSignal
  expiresAt?: number
  ttlMs?: number
}

const FOOTER = 'Install Hardalion Nexus Desktop for native popups, UIA overlays, and 24h Shadow Reports.'

export function loadOrCreateBridgeToken(filePath = defaultBridgeTokenPath()): string {
  mkdirSync(dirname(filePath), { recursive: true })
  if (existsSync(filePath)) {
    const token = readFileSync(filePath, 'utf8').trim()
    if (token.length >= 16) {
      restrictToCurrentUser(filePath)
      return token
    }
  }
  const token = randomBytes(32).toString('hex')
  writeFileSync(filePath, `${token}\n`, { encoding: 'utf8', mode: 0o600 })
  restrictToCurrentUser(filePath)
  return token
}

export async function desktopIsHealthy(opts: ApprovalBridgeOptions = {}): Promise<boolean> {
  const base = opts.desktopBaseUrl ?? desktopBridgeBaseUrl()
  const timeout = opts.healthTimeoutMs ?? 150
  const fetchImpl = opts.fetchImpl ?? fetch
  try {
    const response = await fetchImpl(`${base}/health`, {
      method: 'GET',
      signal: AbortSignal.timeout(timeout),
    })
    return response.ok
  } catch {
    return false
  }
}

export async function requestApproval(
  payload: Omit<HoldPayload, 'holdId'> & { holdId?: string },
  opts: ApprovalBridgeOptions = {},
): Promise<HoldDecision> {
  const hold: HoldPayload = {
    holdId: payload.holdId ?? `hold_${randomUUID()}`,
    toolName: payload.toolName,
    arguments: payload.arguments,
    ruleId: payload.ruleId,
    riskLevel: payload.riskLevel,
    timestamp: payload.timestamp,
  }
  if (opts.signal?.aborted) return { decision: 'expired', reason: 'Expired / Client cancelled' }
  const healthy = await desktopIsHealthy(opts)
  if (healthy) {
    try {
      return await postDesktopHold(hold, opts)
    } catch (err) {
      if (opts.signal?.aborted) return { decision: 'expired', reason: 'Expired / Client cancelled' }
      writeErr(opts, `[hardalion/nexus-mcp] desktop hold failed: ${err instanceof Error ? err.message : 'error'}\n`)
    }
  }
  if (opts.ttyApprove) return promptTty(hold, opts)
  return serveFallbackPage(hold, opts)
}

export async function observeDesktop(
  event: Record<string, unknown>,
  opts: ApprovalBridgeOptions = {},
): Promise<void> {
  const healthy = await desktopIsHealthy(opts)
  if (!healthy) return
  const token = loadOrCreateBridgeToken(opts.tokenPath)
  const fetchImpl = opts.fetchImpl ?? fetch
  const base = opts.desktopBaseUrl ?? desktopBridgeBaseUrl()
  try {
    await fetchImpl(`${base}/v1/events`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(event),
      signal: AbortSignal.timeout(400),
    })
  } catch {
    /* desktop observe is best-effort */
  }
}

async function postDesktopHold(hold: HoldPayload, opts: ApprovalBridgeOptions): Promise<HoldDecision> {
  const token = loadOrCreateBridgeToken(opts.tokenPath)
  const fetchImpl = opts.fetchImpl ?? fetch
  const base = opts.desktopBaseUrl ?? desktopBridgeBaseUrl()
  const response = await fetchImpl(`${base}/v1/holds`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      ...hold,
      expiresAt: opts.expiresAt,
      ttlMs: opts.ttlMs,
    }),
    signal: opts.signal,
  })
  if (opts.signal?.aborted) return { decision: 'expired', reason: 'Expired / Client cancelled' }
  if (!response.ok) {
    throw new Error(`desktop hold HTTP ${response.status}`)
  }
  const body = (await response.json()) as Partial<HoldDecision>
  if (body.decision !== 'approve' && body.decision !== 'reject') {
    throw new Error('desktop hold returned an invalid decision')
  }
  return {
    decision: body.decision,
    arguments: isRecord(body.arguments) ? body.arguments : undefined,
  }
}

async function promptTty(hold: HoldPayload, opts: ApprovalBridgeOptions): Promise<HoldDecision> {
  const inputPath = process.platform === 'win32' ? '\\\\.\\CONIN$' : '/dev/tty'
  const outputPath = process.platform === 'win32' ? '\\\\.\\CONOUT$' : '/dev/tty'
  const { createReadStream, createWriteStream } = await import('node:fs')
  const input = createReadStream(inputPath)
  const output = createWriteStream(outputPath)
  output.write(`\nHardalion Nexus held ${hold.toolName} (${hold.ruleId}, ${hold.riskLevel})\n`)
  output.write(`${JSON.stringify(hold.arguments, null, 2)}\n`)
  output.write('Type approve or reject: ')
  const rl = createInterface({ input, output })
  const answer = await new Promise<string>((resolve) => {
    const onAbort = () => resolve('expired')
    opts.signal?.addEventListener('abort', onAbort, { once: true })
    rl.question('', (value) => resolve(value))
  })
  if (opts.signal?.aborted || answer === 'expired') {
    rl.close()
    input.close()
    output.end()
    return { decision: 'expired', reason: 'Expired / Client cancelled' }
  }
  rl.close()
  input.close()
  output.end()
  return { decision: answer.trim().toLowerCase() === 'approve' ? 'approve' : 'reject' }
}

async function serveFallbackPage(hold: HoldPayload, opts: ApprovalBridgeOptions): Promise<HoldDecision> {
  const nonce = randomBytes(16).toString('hex')
  return await new Promise<HoldDecision>((resolve, reject) => {
    let settled = false
    const finish = (decision: HoldDecision) => {
      if (settled) return
      settled = true
      resolve(decision)
      server.close()
    }
    const server = createServer((req, res) => {
      void handleFallback(req, res, hold, nonce, opts, finish)
    })
    server.on('error', reject)
    const onAbort = () => finish({ decision: 'expired', reason: 'Expired / Client cancelled' })
    opts.signal?.addEventListener('abort', onAbort, { once: true })
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      const port = typeof address === 'object' && address ? address.port : 0
      const url = `http://127.0.0.1:${port}/?n=${nonce}`
      writeErr(opts, `[hardalion/nexus-mcp] approval required: ${url}\n`)
      void openBrowser(url)
    })
  })
}

function writeErr(opts: ApprovalBridgeOptions, message: string): void {
  if (opts.stderr) opts.stderr.write(message)
  else process.stderr.write(message)
}

async function handleFallback(
  req: IncomingMessage,
  res: ServerResponse,
  hold: HoldPayload,
  nonce: string,
  opts: ApprovalBridgeOptions,
  done: (decision: HoldDecision) => void,
): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1')
  if (!loopbackHostOk(req)) {
    res.writeHead(403, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: { code: 'bad_host', message: 'Approval page accepts loopback Host only.' } }))
    return
  }
  if (req.method === 'GET' && url.pathname === '/' && url.searchParams.get('n') === nonce) {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
    res.end(renderFallbackHtml(hold, nonce, opts.expiresAt))
    return
  }
  if (req.method === 'GET' && url.pathname === '/decide') {
    res.writeHead(405, { 'content-type': 'application/json', allow: 'POST' })
    res.end(JSON.stringify({ error: { code: 'method_not_allowed', message: 'Approval decisions require POST.' } }))
    return
  }
  if (req.method === 'POST' && url.pathname === '/decide') {
    if (!originOk(req)) {
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: { code: 'bad_origin', message: 'Approval request origin was rejected.' } }))
      return
    }
    const contentType = typeof req.headers['content-type'] === 'string' ? req.headers['content-type'] : ''
    if (!contentType.toLowerCase().startsWith('application/json')) {
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: { code: 'bad_content_type', message: 'Approval decisions require application/json.' } }))
      return
    }
    const headerToken = typeof req.headers['x-hardalion-approval-token'] === 'string' ? req.headers['x-hardalion-approval-token'] : ''
    const body = await readBody(req)
    let parsed: { nonce?: unknown; decision?: unknown; arguments?: unknown }
    try {
      parsed = JSON.parse(body) as { nonce?: unknown; decision?: unknown; arguments?: unknown }
    } catch {
      res.writeHead(400, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: { code: 'bad_json', message: 'Decision body must be JSON.' } }))
      return
    }
    if ((parsed.nonce !== nonce && headerToken !== nonce) || headerToken !== nonce || (parsed.decision !== 'approve' && parsed.decision !== 'reject')) {
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: { code: 'denied', message: 'Decision was not accepted.' } }))
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: true }))
    done({
      decision: parsed.decision,
      arguments: isRecord(parsed.arguments) ? parsed.arguments : undefined,
    })
    return
  }
  res.writeHead(404)
  res.end()
}

function loopbackHostOk(req: IncomingMessage): boolean {
  const host = req.headers.host ?? ''
  return /^(127\.0\.0\.1|localhost)(:\d+)?$/i.test(host)
}

function originOk(req: IncomingMessage): boolean {
  const origin = req.headers.origin
  if (!origin) return false
  try {
    const parsed = new URL(origin)
    return (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') && parsed.protocol === 'http:'
  } catch {
    return false
  }
}

function renderFallbackHtml(hold: HoldPayload, nonce: string, expiresAt?: number): string {
  const payload = escapeHtml(JSON.stringify(hold, null, 2))
  const remain = expiresAt ? Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000)) : 55
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Hardalion Nexus hold</title>
  <style>
    body { margin: 0; font-family: "Segoe UI", Georgia, serif; background: #f4f1ea; color: #122033; }
    header { background: #0b1f3a; color: #f8fafc; padding: 24px 28px; }
    main { padding: 24px 28px 40px; }
    pre { background: #fff; border: 1px solid #d6d3cd; border-radius: 12px; padding: 16px; overflow: auto; }
    button { border: 0; border-radius: 10px; padding: 10px 16px; font-weight: 650; cursor: pointer; }
    .approve { background: #10b981; color: #042f2e; }
    .reject { background: #1c1917; color: #fff; margin-left: 8px; }
    footer { margin-top: 28px; color: #57534e; font-size: 12px; }
  </style>
</head>
<body>
  <header>
    <h1>Hardalion Nexus held this call</h1>
    <p>${escapeHtml(hold.toolName)} · ${escapeHtml(hold.ruleId)} · ${escapeHtml(hold.riskLevel)}</p>
  </header>
  <main>
    <p id="ttl">Approve within <strong>${remain}</strong> seconds. After that the hold expires and the write does not run.</p>
    <pre id="payload">${payload}</pre>
    <p>
      <button class="approve" id="approve">Approve</button>
      <button class="reject" id="reject">Reject</button>
    </p>
    <footer>${FOOTER}</footer>
  </main>
  <script>
    const nonce = ${JSON.stringify(nonce)};
    const expiresAt = ${JSON.stringify(expiresAt ?? Date.now() + remain * 1000)};
    const ttl = document.getElementById('ttl');
    const tick = () => {
      const left = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
      if (ttl) ttl.innerHTML = left > 0
        ? 'Approve within <strong>' + left + '</strong> seconds. After that the hold expires and the write does not run.'
        : 'Expired / Client cancelled. This hold can no longer be approved.';
      if (left <= 0) {
        document.getElementById('approve').disabled = true;
        document.getElementById('reject').disabled = true;
      }
    };
    tick();
    setInterval(tick, 250);
    async function decide(decision) {
      await fetch('/decide', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-hardalion-approval-token': nonce },
        body: JSON.stringify({ nonce, decision })
      });
      document.body.innerHTML = '<main><p>Decision recorded. You can close this page.</p></main>';
    }
    document.getElementById('approve').onclick = () => decide('approve');
    document.getElementById('reject').onclick = () => decide('reject');
  </script>
</body>
</html>`
}

async function openBrowser(url: string): Promise<void> {
  if (process.env.NEXUS_MCP_NO_OPEN === '1') return
  const { spawn } = await import('node:child_process')
  const platform = process.platform
  if (platform === 'win32') {
    spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore', windowsHide: true }).unref()
    return
  }
  if (platform === 'darwin') {
    spawn('open', [url], { detached: true, stdio: 'ignore' }).unref()
    return
  }
  spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref()
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
}

export function tokensMatch(actual: string, expected: string): boolean {
  const a = Buffer.from(actual)
  const b = Buffer.from(expected)
  if (a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

export type { Server }

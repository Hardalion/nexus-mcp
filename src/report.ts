import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { spawn } from 'node:child_process'
import { canonicalJson, sha256Hex } from './canonical.js'
import { readAuditFile, verifyReceipt, type SignedMcpReceipt } from './audit.js'
import { defaultAuditPath, hardalionHome } from './home.js'
import { loadOrCreateKeys, signDigest } from './keys.js'

export type ShadowReportSummary = {
  windowHours: 24
  generatedAt: string
  totalChecked: number
  allowed: number
  wouldHold: number
  approved: number
  rejected: number
  rulesTriggered: string[]
  actions: Array<{ at: string; decision: string; ruleId: string; toolName: string; receiptId: string }>
}

export function summarizeAuditWindow(entries: SignedMcpReceipt[], now = Date.now()): ShadowReportSummary {
  const cutoff = now - 24 * 60 * 60 * 1000
  const recent = entries.filter((entry) => Date.parse(entry.issuedAt) >= cutoff)
  const rules = new Set<string>()
  let allowed = 0
  let wouldHold = 0
  let approved = 0
  let rejected = 0
  const actions = recent.map((entry) => {
    if (entry.payload.ruleId) rules.add(entry.payload.ruleId)
    if (entry.decision === 'ALLOWED') allowed += 1
    else if (entry.decision === 'WOULD_HOLD') wouldHold += 1
    else if (entry.decision === 'APPROVED') approved += 1
    else rejected += 1
    return {
      at: entry.issuedAt,
      decision: entry.decision,
      ruleId: entry.payload.ruleId,
      toolName: entry.payload.toolName,
      receiptId: entry.receiptId,
    }
  })
  return {
    windowHours: 24,
    generatedAt: new Date(now).toISOString(),
    totalChecked: recent.length,
    allowed,
    wouldHold,
    approved,
    rejected,
    rulesTriggered: [...rules].sort(),
    actions,
  }
}

export function renderShadowReportHtml(summary: ShadowReportSummary, digest: string, signature: string): string {
  const rows = summary.actions
    .map(
      (row) =>
        `<tr><td>${escapeHtml(row.at)}</td><td>${escapeHtml(row.decision)}</td><td>${escapeHtml(row.ruleId)}</td><td>${escapeHtml(row.toolName)}</td><td>${escapeHtml(row.receiptId)}</td></tr>`,
    )
    .join('')
  const rules = summary.rulesTriggered.length
    ? summary.rulesTriggered.map((rule) => `<li>${escapeHtml(rule)}</li>`).join('')
    : '<li>None</li>'
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Hardalion Nexus 24h Shadow Report</title>
  <style>
    :root { color-scheme: light; }
    body { margin: 0; font-family: "Segoe UI", Georgia, serif; background: #f4f1ea; color: #122033; }
    header { background: #0b1f3a; color: #f8fafc; padding: 28px 36px; }
    header h1 { margin: 0 0 6px; font-size: 26px; font-weight: 650; }
    header p { margin: 0; color: #cbd5e1; }
    main { padding: 28px 36px 48px; }
    .grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 18px 0 24px; }
    .card { background: #fff; border: 1px solid #d6d3cd; border-radius: 12px; padding: 14px 16px; }
    .card strong { display: block; font-size: 22px; color: #0b1f3a; }
    table { width: 100%; border-collapse: collapse; background: #fff; }
    th, td { border-bottom: 1px solid #e7e5e4; text-align: left; padding: 8px 10px; font-size: 13px; vertical-align: top; }
    th { background: #0b1f3a; color: #f8fafc; }
    .sig { font-family: Consolas, "Courier New", monospace; font-size: 11px; word-break: break-all; }
    footer { margin-top: 28px; color: #57534e; font-size: 12px; }
    @media print {
      body { background: #fff; }
      header { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    }
  </style>
</head>
<body>
  <header>
    <h1>24-hour Shadow Report</h1>
    <p>Observed MCP tool calls. Credentials stay on this computer.</p>
  </header>
  <main>
    <div class="grid">
      <div class="card">Checked<strong>${summary.totalChecked}</strong></div>
      <div class="card">Allowed<strong>${summary.allowed}</strong></div>
      <div class="card">Would hold<strong>${summary.wouldHold}</strong></div>
      <div class="card">Rejected<strong>${summary.rejected}</strong></div>
    </div>
    <h2>Policy rules triggered</h2>
    <ul>${rules}</ul>
    <h2>Observed actions</h2>
    <table>
      <thead><tr><th>Time</th><th>Decision</th><th>Rule</th><th>Tool</th><th>Receipt</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5">No MCP decisions in the last 24 hours.</td></tr>'}</tbody>
    </table>
    <h2>Integrity</h2>
    <p>SHA-256 digest</p>
    <p class="sig">${escapeHtml(digest)}</p>
    <p>Ed25519 signature</p>
    <p class="sig">${escapeHtml(signature)}</p>
    <footer>Generated locally by Hardalion Nexus | hardalion.com</footer>
  </main>
</body>
</html>`
}

export function buildShadowReport(auditPath = defaultAuditPath()): {
  summary: ShadowReportSummary
  html: string
  digest: string
  signature: string
  verifiedCount: number
} {
  const entries = readAuditFile(auditPath)
  const verifiedCount = entries.filter((entry) => verifyReceipt(entry).ok).length
  const summary = summarizeAuditWindow(entries)
  const digest = sha256Hex(canonicalJson(summary))
  const keys = loadOrCreateKeys()
  const signature = signDigest(digest, keys.seedHex)
  return { summary, html: renderShadowReportHtml(summary, digest, signature), digest, signature, verifiedCount }
}

export function writeAndOpenReport(auditPath = defaultAuditPath()): string {
  const built = buildShadowReport(auditPath)
  const filePath = join(hardalionHome(), 'reports', `shadow-report-${Date.now()}.html`)
  mkdirSync(dirname(filePath), { recursive: true })
  writeFileSync(filePath, built.html, 'utf8')
  openPath(filePath)
  return filePath
}

function openPath(filePath: string): void {
  if (process.env.NEXUS_MCP_NO_OPEN === '1') return
  if (process.platform === 'win32') {
    spawn('cmd', ['/c', 'start', '', filePath], { detached: true, stdio: 'ignore', windowsHide: true }).unref()
    return
  }
  if (process.platform === 'darwin') {
    spawn('open', [filePath], { detached: true, stdio: 'ignore' }).unref()
    return
  }
  spawn('xdg-open', [filePath], { detached: true, stdio: 'ignore' }).unref()
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
}

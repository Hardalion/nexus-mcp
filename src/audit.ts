import { randomUUID } from 'node:crypto'
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { canonicalJson, sha256Hex } from './canonical.js'
import { defaultAuditPath } from './home.js'
import { loadOrCreateKeys, signDigest, verifyDigest, type McpKeyPair } from './keys.js'

export const MCP_RECEIPT_KIND = 'nexus-mcp-audit-receipt' as const
export const MCP_RECEIPT_VERSION = 1 as const

export type AuditDecision = 'ALLOWED' | 'WOULD_HOLD' | 'APPROVED' | 'REJECTED'

export type AuditPayload = {
  toolName: string
  arguments: Record<string, unknown>
  ruleId: string
  riskLevel: string
  mode: 'shadow' | 'live'
  reason: string
  timestamp: string
}

export type SignedMcpReceipt = {
  version: typeof MCP_RECEIPT_VERSION
  kind: typeof MCP_RECEIPT_KIND
  receiptId: string
  issuedAt: string
  decision: AuditDecision
  payload: AuditPayload
  payloadDigest: string
  publicKey: string
  keyId: string
  prevHash: string
  hash: string
  signature: string
}

const GENESIS = '0'.repeat(64)

export class AuditLog {
  private lastHash = GENESIS

  constructor(
    private readonly filePath = defaultAuditPath(),
    private readonly keys: McpKeyPair = loadOrCreateKeys(),
  ) {
    mkdirSync(dirname(this.filePath), { recursive: true })
    this.restore()
  }

  append(decision: AuditDecision, payload: AuditPayload): SignedMcpReceipt {
    const receipt = signDecision({
      keys: this.keys,
      decision,
      payload,
      prevHash: this.lastHash,
    })
    appendFileSync(this.filePath, `${JSON.stringify(receipt)}\n`, 'utf8')
    this.lastHash = receipt.hash
    return receipt
  }

  entries(): SignedMcpReceipt[] {
    return readAuditFile(this.filePath)
  }

  find(receiptId: string): SignedMcpReceipt | undefined {
    return this.entries().find((entry) => entry.receiptId === receiptId)
  }

  private restore(): void {
    if (!existsSync(this.filePath)) return
    const entries = readAuditFile(this.filePath)
    const last = entries[entries.length - 1]
    if (last) this.lastHash = last.hash
  }
}

export function signDecision(input: {
  keys: McpKeyPair
  decision: AuditDecision
  payload: AuditPayload
  prevHash: string
  issuedAt?: string
  receiptId?: string
}): SignedMcpReceipt {
  const issuedAt = input.issuedAt ?? new Date().toISOString()
  const receiptId = input.receiptId ?? `rcpt_${randomUUID()}`
  const payloadDigest = sha256Hex(canonicalJson(input.payload))
  const unsigned = {
    version: MCP_RECEIPT_VERSION,
    kind: MCP_RECEIPT_KIND,
    receiptId,
    issuedAt,
    decision: input.decision,
    payload: input.payload,
    payloadDigest,
    publicKey: input.keys.publicKeyHex,
    keyId: input.keys.keyId,
    prevHash: input.prevHash,
  }
  const hash = sha256Hex(canonicalJson(unsigned))
  const signature = signDigest(payloadDigest, input.keys.seedHex)
  return { ...unsigned, hash, signature }
}

export function verifyReceipt(receipt: SignedMcpReceipt): { ok: true } | { ok: false; message: string } {
  if (receipt.kind !== MCP_RECEIPT_KIND || receipt.version !== MCP_RECEIPT_VERSION) {
    return { ok: false, message: 'Receipt kind is not recognized.' }
  }
  const expectedDigest = sha256Hex(canonicalJson(receipt.payload))
  if (expectedDigest !== receipt.payloadDigest) {
    return { ok: false, message: 'SHA-256 payload digest does not match the receipt payload.' }
  }
  const unsigned = {
    version: receipt.version,
    kind: receipt.kind,
    receiptId: receipt.receiptId,
    issuedAt: receipt.issuedAt,
    decision: receipt.decision,
    payload: receipt.payload,
    payloadDigest: receipt.payloadDigest,
    publicKey: receipt.publicKey,
    keyId: receipt.keyId,
    prevHash: receipt.prevHash,
  }
  if (sha256Hex(canonicalJson(unsigned)) !== receipt.hash) {
    return { ok: false, message: 'Receipt hash does not match the signed fields.' }
  }
  if (!verifyDigest(receipt.payloadDigest, receipt.signature, receipt.publicKey)) {
    return { ok: false, message: 'Ed25519 signature is not valid.' }
  }
  return { ok: true }
}

export function readAuditFile(filePath: string): SignedMcpReceipt[] {
  if (!existsSync(filePath)) return []
  const lines = readFileSync(filePath, 'utf8').split(/\r?\n/)
  const out: SignedMcpReceipt[] = []
  for (const line of lines) {
    if (!line.trim()) continue
    out.push(JSON.parse(line) as SignedMcpReceipt)
  }
  return out
}

export function verifyReceiptById(
  receiptId: string,
  filePath = defaultAuditPath(),
): { ok: true; receipt: SignedMcpReceipt } | { ok: false; message: string } {
  const receipt = readAuditFile(filePath).find((entry) => entry.receiptId === receiptId)
  if (!receipt) return { ok: false, message: `Receipt ${receiptId} was not found.` }
  const checked = verifyReceipt(receipt)
  if (!checked.ok) return checked
  return { ok: true, receipt }
}

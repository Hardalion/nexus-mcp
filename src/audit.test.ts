import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { AuditLog, verifyReceipt } from './audit.js'
import { loadOrCreateKeys } from './keys.js'

describe('audit', () => {
  it('signs a decision and verifies SHA-256 plus Ed25519 locally', () => {
    const dir = mkdtempSync(join(tmpdir(), 'nexus-mcp-audit-'))
    const keys = loadOrCreateKeys(join(dir, 'keys.json'))
    const log = new AuditLog(join(dir, 'audit.jsonl'), keys)
    const receipt = log.append('ALLOWED', {
      toolName: 'read_invoices',
      arguments: { id: 'inv_1' },
      ruleId: 'read_only_allow',
      riskLevel: 'low',
      mode: 'shadow',
      reason: 'Read-only tool',
      timestamp: new Date().toISOString(),
    })
    expect(verifyReceipt(receipt).ok).toBe(true)
    const tampered = { ...receipt, decision: 'REJECTED' as const }
    expect(verifyReceipt(tampered).ok).toBe(false)
    expect(log.find(receipt.receiptId)?.signature).toBe(receipt.signature)
  })
})

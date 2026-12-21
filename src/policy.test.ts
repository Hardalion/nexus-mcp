import { describe, expect, it } from 'vitest'
import { defaultPolicy, evaluateToolCall } from './policy.js'
import { parseYaml } from './yaml.js'

describe('policy', () => {
  it('parses the default YAML and allows read-only tools in under 1ms after warmup', () => {
    const policy = defaultPolicy()
    expect(policy.rules.length).toBeGreaterThan(3)
    evaluateToolCall('read_invoices', { id: 'inv_1' }, policy)
    const decision = evaluateToolCall('read_invoices', { id: 'inv_1' }, policy)
    expect(decision.action).toBe('ALLOW')
    expect(decision.ruleId).toBe('read_only_allow')
    expect(decision.elapsedMs).toBeLessThan(1)
  })

  it('holds SQL mutations, wires, and sensitive arguments', () => {
    const policy = defaultPolicy()
    expect(evaluateToolCall('drop_table', { table: 'invoices' }, policy).action).toBe('HOLD')
    expect(evaluateToolCall('execute_wire', { amount: 20 }, policy).ruleId).toBe('financial_cloud')
    expect(evaluateToolCall('query', { sql: 'DROP TABLE invoices' }, policy).action).toBe('HOLD')
    expect(evaluateToolCall('read_invoices', { note: 'DE89370400440532013000' }, policy).ruleId).toBe('iban_argument')
    expect(evaluateToolCall('read_file', { path: '.env' }, policy).action).toBe('HOLD')
  })

  it('parses nested maps and lists', () => {
    const parsed = parseYaml('version: 1\nmode: shadow\nrules:\n  - id: a\n    action: HOLD\n') as {
      version: number
      rules: Array<{ id: string }>
    }
    expect(parsed.version).toBe(1)
    expect(parsed.rules[0]?.id).toBe('a')
  })
})

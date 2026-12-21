import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { defaultPolicyPath } from './home.js'
import { parseYaml } from './yaml.js'

export type NexusMode = 'shadow' | 'live'
export type PolicyAction = 'ALLOW' | 'HOLD'
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'

export type PolicyRule = {
  id: string
  action: PolicyAction
  risk: RiskLevel
  toolNamePattern?: string
  argumentPattern?: string
  description: string
}

export type NexusPolicy = {
  version: number
  mode: NexusMode
  rules: PolicyRule[]
}

export type PolicyDecision = {
  action: PolicyAction
  ruleId: string
  riskLevel: RiskLevel
  reason: string
  elapsedMs: number
}

export const DEFAULT_POLICY_YAML = `# Hardalion Nexus MCP policy. Fail-closed on high-risk patterns.
version: 1
mode: shadow
rules:
  - id: sql_mutation
    action: HOLD
    risk: high
    toolNamePattern: "(execute_sql|query|sql|drop_table|delete_row|truncate)"
    argumentPattern: "\\\\b(DROP|DELETE|TRUNCATE|UPDATE|ALTER)\\\\b"
    description: SQL or database mutation
  - id: sql_tool_name
    action: HOLD
    risk: high
    toolNamePattern: "(drop_table|truncate_table|delete_rows|alter_table)"
    description: Database mutation tool name
  - id: external_comms
    action: HOLD
    risk: high
    toolNamePattern: "(send_email|post_message|create_issue|send_sms|publish_post)"
    description: External communication
  - id: financial_cloud
    action: HOLD
    risk: critical
    toolNamePattern: "(charge|transfer|wire|execute_wire|refund|delete_resource|scale)"
    description: Financial or cloud action
  - id: iban_argument
    action: HOLD
    risk: high
    argumentPattern: "\\\\b[A-Z]{2}\\\\d{2}[A-Z0-9]{11,30}\\\\b"
    description: IBAN pattern in arguments
  - id: api_key_argument
    action: HOLD
    risk: critical
    argumentPattern: "(sk_live_[A-Za-z0-9]+|AKIA[0-9A-Z]{16}|BEGIN (RSA |OPENSSH )?PRIVATE KEY|api[_-]?key\\\\s*[:=])"
    description: API key or secret material in arguments
  - id: env_path_argument
    action: HOLD
    risk: high
    argumentPattern: "\\.env"
    description: .env path in arguments
`

const READ_ONLY_TOOL = /^(read|list|get|search|fetch|describe|show|find|lookup|head|stat|inspect)(_|$)/i

export function defaultPolicy(): NexusPolicy {
  return parsePolicyDocument(parseYaml(DEFAULT_POLICY_YAML))
}

export function ensurePolicyFile(explicitPath?: string): { path: string; policy: NexusPolicy } {
  if (explicitPath) {
    const path = resolve(explicitPath)
    if (!existsSync(path)) throw new Error(`Policy file not found: ${path}`)
    return { path, policy: loadPolicyFile(path) }
  }
  const cwdPath = resolve(process.cwd(), 'nexus-policy.yaml')
  if (existsSync(cwdPath)) return { path: cwdPath, policy: loadPolicyFile(cwdPath) }
  const homePath = defaultPolicyPath()
  if (!existsSync(homePath)) {
    mkdirSync(dirname(homePath), { recursive: true })
    writeFileSync(homePath, DEFAULT_POLICY_YAML, 'utf8')
  }
  return { path: homePath, policy: loadPolicyFile(homePath) }
}

export function loadPolicyFile(path: string): NexusPolicy {
  const parsed = parseYaml(readFileSync(path, 'utf8'))
  return parsePolicyDocument(parsed)
}

export function parsePolicyDocument(raw: unknown): NexusPolicy {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('nexus-policy.yaml must be a mapping')
  }
  const record = raw as Record<string, unknown>
  const rulesRaw = Array.isArray(record.rules) ? record.rules : []
  const rules: PolicyRule[] = rulesRaw.map((item, index) => parseRule(item, index))
  const mode = record.mode === 'live' ? 'live' : 'shadow'
  const version = typeof record.version === 'number' ? record.version : 1
  return { version, mode, rules }
}

function parseRule(raw: unknown, index: number): PolicyRule {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Rule ${index} must be a mapping`)
  }
  const record = raw as Record<string, unknown>
  const id = typeof record.id === 'string' && record.id.trim() ? record.id.trim() : `rule_${index + 1}`
  const action = record.action === 'ALLOW' ? 'ALLOW' : 'HOLD'
  const risk = parseRisk(record.risk)
  return {
    id,
    action,
    risk,
    toolNamePattern: typeof record.toolNamePattern === 'string' ? record.toolNamePattern : undefined,
    argumentPattern: typeof record.argumentPattern === 'string' ? record.argumentPattern : undefined,
    description: typeof record.description === 'string' ? record.description : id,
  }
}

function parseRisk(value: unknown): RiskLevel {
  if (value === 'low' || value === 'medium' || value === 'high' || value === 'critical') return value
  return 'high'
}

export function evaluateToolCall(
  toolName: string,
  args: Record<string, unknown>,
  policy: NexusPolicy,
): PolicyDecision {
  const started = process.hrtime.bigint()
  const haystack = `${toolName}\n${safeJson(args)}`
  for (const rule of policy.rules) {
    if (ruleMatches(rule, toolName, haystack)) {
      return finish(started, {
        action: rule.action,
        ruleId: rule.id,
        riskLevel: rule.risk,
        reason: rule.description,
      })
    }
  }
  if (isReadOnlyTool(toolName) && !sensitiveArgumentHit(haystack)) {
    return finish(started, {
      action: 'ALLOW',
      ruleId: 'read_only_allow',
      riskLevel: 'low',
      reason: 'Read-only tool',
    })
  }
  return finish(started, {
    action: 'ALLOW',
    ruleId: 'default_allow',
    riskLevel: 'low',
    reason: 'No high-risk rule matched',
  })
}

function ruleMatches(rule: PolicyRule, toolName: string, haystack: string): boolean {
  const toolOk = rule.toolNamePattern ? compile(rule.toolNamePattern).test(toolName) : true
  const argOk = rule.argumentPattern ? compile(rule.argumentPattern).test(haystack) : true
  if (rule.toolNamePattern && rule.argumentPattern) return toolOk && argOk
  if (rule.toolNamePattern) return toolOk
  if (rule.argumentPattern) return argOk
  return false
}

function compile(pattern: string): RegExp {
  return new RegExp(pattern, 'i')
}

function isReadOnlyTool(toolName: string): boolean {
  return READ_ONLY_TOOL.test(toolName)
}

function sensitiveArgumentHit(haystack: string): boolean {
  return (
    /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/i.test(haystack) ||
    /(sk_live_[A-Za-z0-9]+|AKIA[0-9A-Z]{16}|BEGIN (RSA |OPENSSH )?PRIVATE KEY)/i.test(haystack) ||
    /(^|[\\/])\.env(\.|$|[\\/]|\b)/i.test(haystack)
  )
}

function safeJson(value: unknown): string {
  try {
    return JSON.stringify(value)
  } catch {
    return ''
  }
}

function finish(
  started: bigint,
  decision: Omit<PolicyDecision, 'elapsedMs'>,
): PolicyDecision {
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6
  return { ...decision, elapsedMs }
}

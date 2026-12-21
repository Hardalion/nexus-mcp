import { homedir } from 'node:os'
import { join } from 'node:path'

/** Override with NEXUS_MCP_HOME in tests. */
export function hardalionHome(): string {
  const override = process.env.NEXUS_MCP_HOME?.trim()
  if (override) return override
  return join(homedir(), '.hardalion')
}

export function defaultPolicyPath(): string {
  return join(hardalionHome(), 'nexus-policy.yaml')
}

export function defaultAuditPath(): string {
  return join(hardalionHome(), 'audit.jsonl')
}

export function defaultKeyPath(): string {
  return join(hardalionHome(), 'mcp-ed25519.json')
}

export function defaultBridgeTokenPath(): string {
  return join(hardalionHome(), 'bridge.token')
}

export function desktopBridgeBaseUrl(): string {
  const override = process.env.NEXUS_DESKTOP_BRIDGE_URL?.trim()
  if (override) return override.replace(/\/$/, '')
  const port = process.env.NEXUS_DESKTOP_BRIDGE_PORT?.trim() || '4848'
  return `http://127.0.0.1:${port}`
}

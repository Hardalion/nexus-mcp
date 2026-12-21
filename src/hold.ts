export const DEFAULT_HOLD_TTL_MS = 55_000
export const POLICY_DENIED_CODE = -32003
export const HOLD_EXPIRED_CODE = -32003

export type PendingHold = {
  requestId: string | number
  holdId: string
  abort: AbortController
  expiresAt: number
  timer: NodeJS.Timeout
}

export function holdTtlMs(override?: number): number {
  if (typeof override === 'number' && Number.isFinite(override) && override > 0) return override
  const raw = process.env.NEXUS_MCP_HOLD_TTL_MS?.trim()
  const parsed = raw ? Number(raw) : DEFAULT_HOLD_TTL_MS
  return Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_HOLD_TTL_MS
}

export function requestKey(id: unknown): string | null {
  if (typeof id === 'string' || typeof id === 'number') return String(id)
  return null
}

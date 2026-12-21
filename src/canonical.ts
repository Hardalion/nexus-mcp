import { createHash } from 'node:crypto'

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype'])

/** Sorted-key JSON used by ADAP receipts and Nexus Desktop audit receipts. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value))
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => sortValue(item))
  if (value && typeof value === 'object') {
    const proto = Object.getPrototypeOf(value)
    if (proto !== Object.prototype && proto !== null) {
      throw new Error('canonicalJson rejects objects with a non-plain prototype')
    }
    const record = value as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(record).sort()) {
      if (DANGEROUS_KEYS.has(key)) throw new Error(`canonicalJson rejects dangerous key: ${key}`)
      out[key] = sortValue(record[key])
    }
    return out
  }
  if (typeof value === 'number' && !Number.isFinite(value)) {
    throw new Error('canonicalJson rejects non-finite numbers')
  }
  return value
}

export function sha256Hex(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex')
}

export function sha256Bytes(value: string | Buffer): Buffer {
  return createHash('sha256').update(value).digest()
}

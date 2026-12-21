import { createPrivateKey, createPublicKey, randomBytes, sign, verify, type KeyObject } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { sha256Hex } from './canonical.js'
import { restrictToCurrentUser } from './fs-acl.js'
import { defaultKeyPath } from './home.js'

/** RFC 8410 PKCS#8 prefix for a raw 32-byte Ed25519 seed. Same bytes as adap-verify. */
const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')
/** RFC 8410 SPKI prefix for a raw 32-byte Ed25519 public key. */
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const HEX_32 = /^[0-9a-f]{64}$/
const HEX_64 = /^[0-9a-f]{128}$/

export type McpKeyPair = {
  seedHex: string
  publicKeyHex: string
  keyId: string
}

export function generateSeedHex(): string {
  return randomBytes(32).toString('hex')
}

export function publicKeyHexFromSeed(seedHex: string): string {
  const der = createPublicKey(privateKeyFromSeed(seedHex)).export({ format: 'der', type: 'spki' })
  return Buffer.from(der.subarray(der.length - 32)).toString('hex')
}

export function ed25519KeyId(publicKeyHex: string): string {
  const pub = normalizeHex(publicKeyHex)
  if (!HEX_32.test(pub)) throw new Error('Ed25519 public key must be 32 bytes hex')
  return `ed25519:${sha256Hex(Buffer.from(pub, 'hex')).slice(0, 16)}`
}

export function loadOrCreateKeys(filePath = defaultKeyPath()): McpKeyPair {
  mkdirSync(dirname(filePath), { recursive: true })
  if (existsSync(filePath)) {
    const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as Partial<McpKeyPair>
    if (typeof parsed.seedHex === 'string' && HEX_32.test(normalizeHex(parsed.seedHex))) {
      const seedHex = normalizeHex(parsed.seedHex)
      const publicKeyHex = publicKeyHexFromSeed(seedHex)
      restrictToCurrentUser(filePath)
      return { seedHex, publicKeyHex, keyId: ed25519KeyId(publicKeyHex) }
    }
  }
  const seedHex = generateSeedHex()
  const publicKeyHex = publicKeyHexFromSeed(seedHex)
  const pair = { seedHex, publicKeyHex, keyId: ed25519KeyId(publicKeyHex) }
  writeFileSync(filePath, `${JSON.stringify(pair, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  restrictToCurrentUser(filePath)
  return pair
}

/** Sign the raw SHA-256 digest bytes with Ed25519. */
export function signDigest(digestHex: string, seedHex: string): string {
  const digest = Buffer.from(normalizeHex(digestHex), 'hex')
  if (digest.length !== 32) throw new Error('SHA-256 digest must be 32 bytes')
  return sign(null, digest, privateKeyFromSeed(seedHex)).toString('hex')
}

export function verifyDigest(digestHex: string, signatureHex: string, publicKeyHex: string): boolean {
  try {
    const digest = Buffer.from(normalizeHex(digestHex), 'hex')
    const sig = normalizeHex(signatureHex)
    const pub = normalizeHex(publicKeyHex)
    if (digest.length !== 32 || !HEX_64.test(sig) || !HEX_32.test(pub)) return false
    return verify(null, digest, publicKeyFromHex(pub), Buffer.from(sig, 'hex'))
  } catch {
    return false
  }
}

function privateKeyFromSeed(seedHex: string): KeyObject {
  const seed = normalizeHex(seedHex)
  if (!HEX_32.test(seed)) throw new Error('Ed25519 seed must be 32 bytes hex')
  return createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, Buffer.from(seed, 'hex')]),
    format: 'der',
    type: 'pkcs8',
  })
}

function publicKeyFromHex(publicKeyHex: string): KeyObject {
  return createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, Buffer.from(normalizeHex(publicKeyHex), 'hex')]),
    format: 'der',
    type: 'spki',
  })
}

function normalizeHex(value: string): string {
  return (value.startsWith('0x') ? value.slice(2) : value).trim().toLowerCase()
}

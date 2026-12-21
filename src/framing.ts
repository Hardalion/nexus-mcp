export type FrameKind = 'ndjson' | 'content-length'

export type FramedMessage = {
  kind: FrameKind
  raw: Buffer
  body: string
  json: unknown
  parseError?: string
}

export const MAX_FRAME_BYTES = 8 * 1024 * 1024

/**
 * Incremental MCP stdio reader. Accepts newline-delimited JSON and LSP Content-Length frames.
 */
export class MessageFramer {
  private buffer = Buffer.alloc(0)
  private kind: FrameKind | null = null

  push(chunk: Buffer): FramedMessage[] {
    this.buffer = Buffer.concat([this.buffer, chunk])
    if (this.buffer.length > MAX_FRAME_BYTES) {
      const raw = this.buffer
      this.buffer = Buffer.alloc(0)
      return [{
        kind: this.kind ?? 'ndjson',
        raw,
        body: '',
        json: null,
        parseError: 'Frame exceeds the maximum allowed size.',
      }]
    }
    const out: FramedMessage[] = []
    for (;;) {
      const next = this.takeOne()
      if (!next) break
      out.push(next)
    }
    return out
  }

  detectedKind(): FrameKind | null {
    return this.kind
  }

  private takeOne(): FramedMessage | null {
    if (this.buffer.length === 0) return null
    if (this.kind === null) this.kind = detectKind(this.buffer)
    if (this.kind === 'content-length') return this.takeContentLength()
    return this.takeNdjson()
  }

  private takeNdjson(): FramedMessage | null {
    const nl = this.buffer.indexOf(0x0a)
    if (nl === -1) return null
    let end = nl
    if (end > 0 && this.buffer[end - 1] === 0x0d) end -= 1
    const bodyBuf = this.buffer.subarray(0, end)
    const raw = this.buffer.subarray(0, nl + 1)
    this.buffer = this.buffer.subarray(nl + 1)
    return frameFromBody('ndjson', Buffer.from(raw), bodyBuf)
  }

  private takeContentLength(): FramedMessage | null {
    const sep = indexOfHeaderEnd(this.buffer)
    if (sep === -1) return null
    const header = this.buffer.subarray(0, sep.index).toString('utf8')
    const match = /Content-Length:\s*(\d+)/i.exec(header)
    if (!match) {
      this.kind = 'ndjson'
      return this.takeNdjson()
    }
    const length = Number(match[1])
    if (!Number.isFinite(length) || length < 0 || length > MAX_FRAME_BYTES) {
      const raw = this.buffer
      this.buffer = Buffer.alloc(0)
      return {
        kind: 'content-length',
        raw: Buffer.from(raw),
        body: '',
        json: null,
        parseError: 'Frame exceeds the maximum allowed size.',
      }
    }
    const start = sep.index + sep.size
    if (this.buffer.length < start + length) return null
    const bodyBuf = this.buffer.subarray(start, start + length)
    const raw = this.buffer.subarray(0, start + length)
    this.buffer = this.buffer.subarray(start + length)
    return frameFromBody('content-length', Buffer.from(raw), bodyBuf)
  }
}

export function encodeMessage(message: unknown, kind: FrameKind): Buffer {
  const body = Buffer.from(JSON.stringify(message), 'utf8')
  if (kind === 'content-length') {
    return Buffer.concat([Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, 'utf8'), body])
  }
  return Buffer.concat([body, Buffer.from('\n', 'utf8')])
}

export function parseJsonStrict(body: string): { json: unknown; parseError?: string } {
  if (body.includes('\0')) return { json: null, parseError: 'JSON must not contain null bytes.' }
  try {
    const duplicate = findDuplicateKey(body)
    if (duplicate) return { json: null, parseError: `Duplicate JSON key: ${duplicate}` }
    return { json: JSON.parse(body) as unknown }
  } catch {
    return { json: null, parseError: 'Parse error' }
  }
}

function frameFromBody(kind: FrameKind, raw: Buffer, bodyBuf: Buffer): FramedMessage {
  if (bodyBuf.length > MAX_FRAME_BYTES) {
    return { kind, raw, body: '', json: null, parseError: 'Frame exceeds the maximum allowed size.' }
  }
  if (bodyBuf.includes(0)) {
    return { kind, raw, body: '', json: null, parseError: 'JSON must not contain null bytes.' }
  }
  const body = bodyBuf.toString('utf8')
  const parsed = parseJsonStrict(body)
  return { kind, raw, body, json: parsed.json, parseError: parsed.parseError }
}

function detectKind(buffer: Buffer): FrameKind {
  const head = buffer.subarray(0, Math.min(buffer.length, 32)).toString('utf8')
  if (/^Content-Length:/i.test(head)) return 'content-length'
  return 'ndjson'
}

function indexOfHeaderEnd(buffer: Buffer): { index: number; size: number } | -1 {
  const crlf = buffer.indexOf('\r\n\r\n')
  if (crlf !== -1) return { index: crlf, size: 4 }
  const lf = buffer.indexOf('\n\n')
  if (lf !== -1) return { index: lf, size: 2 }
  return -1
}

function findDuplicateKey(body: string): string | null {
  const stack: Array<Set<string> | null> = []
  let i = 0
  const skipWs = () => {
    while (i < body.length && /\s/.test(body[i] ?? '')) i += 1
  }
  const parseString = (): string => {
    i += 1
    let out = ''
    while (i < body.length) {
      const ch = body[i]
      if (ch === '\\') {
        out += body[i + 1] ?? ''
        i += 2
        continue
      }
      if (ch === '"') {
        i += 1
        return out
      }
      out += ch
      i += 1
    }
    return out
  }
  while (i < body.length) {
    const ch = body[i]
    if (ch === '"') {
      const value = parseString()
      skipWs()
      if (body[i] === ':' && stack.length > 0) {
        const current = stack[stack.length - 1]
        if (current) {
          if (current.has(value)) return value
          current.add(value)
        }
      }
      continue
    }
    if (ch === '{') {
      stack.push(new Set())
      i += 1
      continue
    }
    if (ch === '[') {
      stack.push(null)
      i += 1
      continue
    }
    if (ch === '}' || ch === ']') {
      stack.pop()
      i += 1
      continue
    }
    i += 1
  }
  return null
}

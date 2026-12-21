export type FrameKind = 'ndjson' | 'content-length'

export type FramedMessage = {
  kind: FrameKind
  raw: Buffer
  body: string
  json: Record<string, unknown> | null
}

/**
 * Incremental MCP stdio reader. Accepts newline-delimited JSON and LSP Content-Length frames.
 */
export class MessageFramer {
  private buffer = Buffer.alloc(0)
  private kind: FrameKind | null = null

  push(chunk: Buffer): FramedMessage[] {
    this.buffer = Buffer.concat([this.buffer, chunk])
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
    const body = bodyBuf.toString('utf8')
    return { kind: 'ndjson', raw: Buffer.from(raw), body, json: parseJson(body) }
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
    const start = sep.index + sep.size
    if (this.buffer.length < start + length) return null
    const bodyBuf = this.buffer.subarray(start, start + length)
    const raw = this.buffer.subarray(0, start + length)
    this.buffer = this.buffer.subarray(start + length)
    const body = bodyBuf.toString('utf8')
    return { kind: 'content-length', raw: Buffer.from(raw), body, json: parseJson(body) }
  }
}

export function encodeMessage(message: unknown, kind: FrameKind): Buffer {
  const body = Buffer.from(JSON.stringify(message), 'utf8')
  if (kind === 'content-length') {
    return Buffer.concat([Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, 'utf8'), body])
  }
  return Buffer.concat([body, Buffer.from('\n', 'utf8')])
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

function parseJson(body: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(body) as unknown
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>
    }
    return null
  } catch {
    return null
  }
}

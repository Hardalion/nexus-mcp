/**
 * Minimal YAML subset for nexus-policy.yaml.
 * Supports comments, nested maps, lists of maps, quoted strings, booleans, and numbers.
 */

export function parseYaml(text: string): unknown {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/)
  const tokens: Array<{ indent: number; content: string }> = []
  for (const raw of lines) {
    const stripped = stripComment(raw)
    if (stripped.trim().length === 0) continue
    const indent = stripped.match(/^ */)?.[0].length ?? 0
    tokens.push({ indent, content: stripped.trim() })
  }
  const parsed = parseBlock(tokens, 0, 0)
  return parsed.value
}

function stripComment(line: string): string {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]
    if (quote) {
      if (ch === quote && line[i - 1] !== '\\') quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#') return line.slice(0, i)
  }
  return line
}

function parseBlock(
  tokens: Array<{ indent: number; content: string }>,
  index: number,
  indent: number,
): { value: unknown; next: number } {
  if (index >= tokens.length) return { value: {}, next: index }
  const first = tokens[index]
  if (!first || first.indent < indent) return { value: {}, next: index }
  if (first.content.startsWith('- ')) return parseList(tokens, index, first.indent)
  return parseMap(tokens, index, first.indent)
}

function parseMap(
  tokens: Array<{ indent: number; content: string }>,
  index: number,
  indent: number,
): { value: Record<string, unknown>; next: number } {
  const out: Record<string, unknown> = {}
  let i = index
  while (i < tokens.length) {
    const token = tokens[i]
    if (!token || token.indent < indent) break
    if (token.indent > indent) throw new Error(`Unexpected indent at: ${token.content}`)
    if (token.content.startsWith('- ')) break
    const colon = splitKey(token.content)
    if (!colon) throw new Error(`Expected key: value, got: ${token.content}`)
    i += 1
    if (colon.value.length > 0) {
      out[colon.key] = parseScalar(colon.value)
      continue
    }
    const next = tokens[i]
    if (!next || next.indent <= token.indent) {
      out[colon.key] = {}
      continue
    }
    const nested = parseBlock(tokens, i, next.indent)
    out[colon.key] = nested.value
    i = nested.next
  }
  return { value: out, next: i }
}

function parseList(
  tokens: Array<{ indent: number; content: string }>,
  index: number,
  indent: number,
): { value: unknown[]; next: number } {
  const out: unknown[] = []
  let i = index
  while (i < tokens.length) {
    const token = tokens[i]
    if (!token || token.indent < indent) break
    if (token.indent > indent) throw new Error(`Unexpected indent at: ${token.content}`)
    if (!token.content.startsWith('- ')) break
    const rest = token.content.slice(2).trim()
    i += 1
    if (rest.length === 0) {
      const next = tokens[i]
      if (!next || next.indent <= indent) {
        out.push(null)
        continue
      }
      const nested = parseBlock(tokens, i, next.indent)
      out.push(nested.value)
      i = nested.next
      continue
    }
    const colon = splitKey(rest)
    if (!colon) {
      out.push(parseScalar(rest))
      continue
    }
    const item: Record<string, unknown> = {}
    if (colon.value.length > 0) item[colon.key] = parseScalar(colon.value)
    else item[colon.key] = {}
    const next = tokens[i]
    if (next && next.indent > indent) {
      const nested = parseMap(tokens, i, next.indent)
      Object.assign(item, nested.value)
      i = nested.next
    }
    out.push(item)
  }
  return { value: out, next: i }
}

function splitKey(content: string): { key: string; value: string } | null {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i]
    if (quote) {
      if (ch === quote && content[i - 1] !== '\\') quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === ':') {
      const key = unquote(content.slice(0, i).trim())
      const value = content.slice(i + 1).trim()
      if (!key) return null
      return { key, value }
    }
  }
  return null
}

function parseScalar(raw: string): unknown {
  if (raw === 'true') return true
  if (raw === 'false') return false
  if (raw === 'null' || raw === '~') return null
  if (/^-?\d+$/.test(raw)) return Number(raw)
  if (/^-?\d+\.\d+$/.test(raw)) return Number(raw)
  return unquote(raw)
}

function unquote(value: string): string {
  if (value.startsWith("'") && value.endsWith("'") && value.length >= 2) {
    return value.slice(1, -1)
  }
  if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
    return value
      .slice(1, -1)
      .replaceAll('\\\\', '\\')
      .replaceAll('\\"', '"')
      .replaceAll('\\n', '\n')
  }
  return value
}

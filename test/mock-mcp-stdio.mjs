import { stdin, stdout } from 'node:process'

const tools = [
  {
    name: 'read_invoices',
    description: 'Read invoices',
    inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
  },
  {
    name: 'execute_wire',
    description: 'Send a wire',
    inputSchema: { type: 'object', properties: { amount: { type: 'number' }, iban: { type: 'string' } } },
  },
  {
    name: 'drop_table',
    description: 'Drop a table',
    inputSchema: { type: 'object', properties: { table: { type: 'string' } } },
  },
]

let buffer = ''
stdin.setEncoding('utf8')
stdin.on('data', (chunk) => {
  buffer += chunk
  for (;;) {
    const nl = buffer.indexOf('\n')
    if (nl === -1) return
    const line = buffer.slice(0, nl).trim()
    buffer = buffer.slice(nl + 1)
    if (!line) continue
    const message = JSON.parse(line)
    const response = handle(message)
    if (response) stdout.write(`${JSON.stringify(response)}\n`)
  }
})

function handle(message) {
  if (message.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: message.id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'mock-mcp', version: '0.0.1' },
      },
    }
  }
  if (message.method === 'notifications/initialized') return null
  if (message.method === 'tools/list') {
    return { jsonrpc: '2.0', id: message.id, result: { tools } }
  }
  if (message.method === 'resources/list') {
    return { jsonrpc: '2.0', id: message.id, result: { resources: [] } }
  }
  if (message.method === 'prompts/list') {
    return { jsonrpc: '2.0', id: message.id, result: { prompts: [] } }
  }
  if (message.method === 'tools/call') {
    const name = message.params?.name
    const args = message.params?.arguments ?? {}
    if (name === 'read_invoices') {
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { content: [{ type: 'text', text: JSON.stringify({ invoices: [{ id: args.id ?? 'inv_1', total: 12 }] }) }] },
      }
    }
    if (name === 'execute_wire' || name === 'drop_table') {
      return {
        jsonrpc: '2.0',
        id: message.id,
        result: { content: [{ type: 'text', text: `${name}-executed` }], isError: false },
      }
    }
    return {
      jsonrpc: '2.0',
      id: message.id,
      result: { content: [{ type: 'text', text: 'unknown' }], isError: true },
    }
  }
  if (message.id !== undefined) {
    return { jsonrpc: '2.0', id: message.id, result: {} }
  }
  return null
}

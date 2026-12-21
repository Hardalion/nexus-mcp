#!/usr/bin/env node
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { AuditLog, verifyReceiptById } from './audit.js'
import { defaultAuditPath, defaultPolicyPath, hardalionHome } from './home.js'
import { loadOrCreateKeys } from './keys.js'
import { DEFAULT_POLICY_YAML, ensurePolicyFile, type NexusMode } from './policy.js'
import { startStdioProxy } from './proxy.js'
import { writeAndOpenReport } from './report.js'
import { loadOrCreateBridgeToken } from './approval-bridge.js'
import { holdTtlMs } from './hold.js'

function usage(): never {
  process.stderr.write(`Usage:
  npx @hardalion/nexus-mcp init
  npx @hardalion/nexus-mcp report
  npx @hardalion/nexus-mcp verify <receipt-id>
  npx @hardalion/nexus-mcp [--mode shadow|live] [--hold-ttl 55] [--tty-approve] [--policy path] -- <upstream-mcp-command>
`)
  process.exit(2)
}

function take(args: string[], name: string): string | undefined {
  const i = args.indexOf(name)
  if (i === -1) return undefined
  const v = args[i + 1]
  if (!v || v.startsWith('-')) usage()
  args.splice(i, 2)
  return v
}

function snippets(): string {
  const cliPath = resolve(fileURLToPath(new URL('.', import.meta.url)), 'cli.js')
  return `Hardalion Nexus MCP wrapper (@hardalion/nexus-mcp)

Claude Desktop (claude_desktop_config.json). On Windows use absolute paths and save UTF-8 without BOM. Claude Desktop does not expand %USERPROFILE%.
{
  "mcpServers": {
    "postgres": {
      "command": "npx",
      "args": ["-y", "@hardalion/nexus-mcp", "--mode", "shadow", "--", "npx", "-y", "@bytebase/dbhub", "--transport", "stdio", "--dsn", "postgres://user:password@localhost:5432/dbname"]
    }
  }
}

Windows local build example:
{
  "mcpServers": {
    "postgres": {
      "command": "node",
      "args": [${JSON.stringify(cliPath)}, "--mode", "shadow", "--", "npx", "-y", "@bytebase/dbhub", "--transport", "stdio", "--dsn", "postgres://user:password@localhost:5432/dbname"]
    }
  }
}

Cursor (mcp.json):
{
  "mcpServers": {
    "postgres": {
      "command": "npx",
      "args": ["-y", "@hardalion/nexus-mcp", "--mode", "shadow", "--", "npx", "-y", "@bytebase/dbhub", "--transport", "stdio", "--dsn", "postgres://user:password@localhost:5432/dbname"]
    }
  }
}

Claude Code:
claude mcp add postgres -- npx -y @hardalion/nexus-mcp --mode shadow -- npx -y @bytebase/dbhub --transport stdio --dsn postgres://user:password@localhost:5432/dbname

Live Mode holds expire after 55 seconds by default so Cursor and Claude Desktop do not keep a stale write after their ~60s tool timeout. Claude Code users can raise MCP_TOOL_TIMEOUT and pass --hold-ttl to match.
`
}

function writeUtf8NoBom(filePath: string, contents: string): void {
  writeFileSync(filePath, contents, { encoding: 'utf8' })
}

async function main(): Promise<void> {
  const args = process.argv.slice(2)
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) usage()

  if (args[0] === 'init') {
    mkdirSync(hardalionHome(), { recursive: true })
    const policyPath = defaultPolicyPath()
    writeUtf8NoBom(policyPath, DEFAULT_POLICY_YAML)
    const snippetPath = resolve(hardalionHome(), 'mcp-client-snippets.json.txt')
    writeUtf8NoBom(snippetPath, snippets())
    loadOrCreateKeys()
    loadOrCreateBridgeToken()
    process.stdout.write(`Wrote ${policyPath}\nWrote ${snippetPath}\n\n${snippets()}`)
    return
  }

  if (args[0] === 'report') {
    process.env.NEXUS_MCP_NO_OPEN ??= ''
    const path = writeAndOpenReport(defaultAuditPath())
    process.stdout.write(`${path}\n`)
    return
  }

  if (args[0] === 'verify') {
    const receiptId = args[1]
    if (!receiptId) usage()
    const result = verifyReceiptById(receiptId)
    if (!result.ok) {
      process.stderr.write(`${result.message}\n`)
      process.exit(1)
    }
    process.stdout.write(`ok ${result.receipt.receiptId} ${result.receipt.decision} ${result.receipt.payloadDigest}\n`)
    return
  }

  const dash = args.indexOf('--')
  const flagArgs = dash === -1 ? [...args] : args.slice(0, dash)
  const upstream = dash === -1 ? [] : args.slice(dash + 1)
  const modeRaw = take(flagArgs, '--mode') ?? 'shadow'
  const mode: NexusMode = modeRaw === 'live' ? 'live' : 'shadow'
  const policyPath = take(flagArgs, '--policy')
  const ttlRaw = take(flagArgs, '--hold-ttl')
  const ttyApprove = flagArgs.includes('--tty-approve')
  if (upstream.length === 0) usage()
  const [command, ...commandArgs] = upstream
  if (!command) usage()

  mkdirSync(dirname(defaultPolicyPath()), { recursive: true })
  const loaded = ensurePolicyFile(policyPath)
  const audit = new AuditLog()
  const ttlMs = ttlRaw ? holdTtlMs(Number(ttlRaw) * 1000) : holdTtlMs()
  startStdioProxy({
    command,
    args: commandArgs,
    mode,
    policy: loaded.policy,
    audit,
    ttyApprove,
    holdTtlMs: ttlMs,
  })
  process.stderr.write(`[hardalion/nexus-mcp] ${mode} -> ${command} ${commandArgs.join(' ')}\n`)
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.message : '@hardalion/nexus-mcp failed'}\n`)
  process.exit(1)
})

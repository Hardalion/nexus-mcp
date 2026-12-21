import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { describe, expect, it } from 'vitest'
import { fileURLToPath } from 'node:url'

describe('init encoding', () => {
  it('writes UTF-8 without BOM and dbhub snippets', () => {
    const home = mkdtempSync(join(tmpdir(), 'nexus-mcp-init-'))
    const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url))
    const result = spawnSync(process.execPath, [cli, 'init'], {
      encoding: 'utf8',
      env: { ...process.env, NEXUS_MCP_HOME: home, NEXUS_MCP_NO_OPEN: '1' },
    })
    expect(result.status).toBe(0)
    expect(result.stdout).toContain('@bytebase/dbhub')
    expect(result.stdout).toContain('@hardalion/nexus-mcp')
    expect(result.stdout).not.toContain('server-postgres')
    const policy = readFileSync(join(home, 'nexus-policy.yaml'))
    expect(policy[0]).not.toBe(0xef)
    const snippets = readFileSync(join(home, 'mcp-client-snippets.json.txt'))
    expect(snippets[0]).not.toBe(0xef)
    expect(snippets.toString('utf8')).toContain('@bytebase/dbhub')
    expect(snippets.toString('utf8')).not.toContain('server-postgres')
  })
})

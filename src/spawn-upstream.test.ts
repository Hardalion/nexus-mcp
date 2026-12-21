import { describe, expect, it } from 'vitest'
import { assertSafeWindowsArgs, quoteWindowsArg, resolveNpxCli, resolveSpawn, spawnUpstream } from './spawn-upstream.js'

describe('windows spawn', () => {
  it('quotes args with spaces', () => {
    expect(quoteWindowsArg('Hardalion Nexus')).toBe('"Hardalion Nexus"')
    expect(quoteWindowsArg('npx')).toBe('npx')
  })

  it('resolves npx through node and npx-cli.js on Windows', () => {
    if (process.platform !== 'win32') return
    const npxCli = resolveNpxCli()
    expect(npxCli).toBeTruthy()
    const resolved = resolveSpawn('npx', ['-y', '@bytebase/dbhub@2.3.0', '--demo'])
    expect(resolved.command).toBe(process.execPath)
    expect(resolved.args[0]).toBe(npxCli)
    expect(resolved.args).toContain('@bytebase/dbhub@2.3.0')
  })

  it('rejects shell metacharacters when cmd.exe is required', () => {
    expect(() => assertSafeWindowsArgs('custom.cmd', ['ok', 'a&b'])).toThrow(/metacharacters/)
    expect(() => assertSafeWindowsArgs('custom.cmd', ['ok', 'a|b'])).toThrow(/metacharacters/)
  })

  it('spawns npx on this platform and keeps stdout usable', async () => {
    const child = spawnUpstream('npx', ['--version'])
    const stdoutPromise = readAll(child.stdout)
    const stderrPromise = readAll(child.stderr)
    const code = await Promise.race([
      new Promise<number | null>((resolve, reject) => {
        child.on('error', reject)
        child.on('exit', resolve)
      }),
      new Promise<never>((_, reject) => {
        setTimeout(() => {
          child.kill()
          reject(new Error('npx spawn timed out'))
        }, 10_000)
      }),
    ])
    const stdout = await stdoutPromise
    const stderr = await stderrPromise
    expect(code).toBe(0)
    expect(stdout.trim().length).toBeGreaterThan(0)
    expect(stderr.includes('JSON')).toBe(false)
  })
})

function readAll(stream: NodeJS.ReadableStream): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    stream.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)))
    stream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    stream.on('error', reject)
  })
}

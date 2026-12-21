import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'

const WINDOWS_META = /[&|<>^%\r\n]/

export function spawnUpstream(
  command: string,
  args: string[],
  env?: NodeJS.ProcessEnv,
): ChildProcessWithoutNullStreams {
  const resolved = resolveSpawn(command, args)
  return spawn(resolved.command, resolved.args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, ...env },
    shell: false,
    windowsHide: true,
    windowsVerbatimArguments: resolved.windowsVerbatimArguments,
  })
}

export function resolveSpawn(
  command: string,
  args: string[],
): { command: string; args: string[]; windowsVerbatimArguments?: boolean } {
  if (process.platform !== 'win32') return { command, args }
  if (isNpxCommand(command)) {
    const npxCli = resolveNpxCli()
    if (npxCli) return { command: process.execPath, args: [npxCli, ...args] }
  }
  if (needsWindowsCmd(command)) {
    assertSafeWindowsArgs(command, args)
    const cmdline = [command, ...args].map(quoteWindowsArg).join(' ')
    return {
      command: process.env.ComSpec || 'cmd.exe',
      args: ['/d', '/s', '/c', `"${cmdline}"`],
      windowsVerbatimArguments: true,
    }
  }
  return { command, args }
}

export function resolveNpxCli(): string | null {
  const nodeDir = dirname(process.execPath)
  const candidates = [
    join(nodeDir, 'node_modules', 'npm', 'bin', 'npx-cli.js'),
    join(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npx-cli.js'),
  ]
  return candidates.find((candidate) => existsSync(candidate)) ?? null
}

export function needsWindowsCmd(command: string): boolean {
  const lower = command.toLowerCase()
  if (lower.endsWith('.exe')) return false
  if (command.includes('\\') || command.includes('/')) {
    return lower.endsWith('.cmd') || lower.endsWith('.bat')
  }
  return lower !== 'node'
}

export function quoteWindowsArg(arg: string): string {
  if (arg.length === 0) return '""'
  if (!/[\s"]/.test(arg)) return arg
  return `"${arg.replace(/"/g, '\\"')}"`
}

export function assertSafeWindowsArgs(command: string, args: string[]): void {
  for (const value of [command, ...args]) {
    if (WINDOWS_META.test(value)) {
      throw new Error('Refusing to pass Windows shell metacharacters through cmd.exe')
    }
  }
}

function isNpxCommand(command: string): boolean {
  const lower = command.toLowerCase().replace(/\\/g, '/')
  return lower === 'npx' || lower === 'npx.cmd' || lower.endsWith('/npx') || lower.endsWith('/npx.cmd')
}

import { spawnSync } from 'node:child_process'
import { userInfo } from 'node:os'

/** Restrict a secret file to the current user. POSIX uses 0600. Windows uses icacls. */
export function restrictToCurrentUser(filePath: string): void {
  if (process.platform !== 'win32') return
  const user = process.env.USERNAME || userInfo().username
  if (!user) return
  spawnSync('icacls', [filePath, '/inheritance:r'], { windowsHide: true, stdio: 'ignore' })
  spawnSync('icacls', [filePath, '/grant:r', `${user}:(R,W)`], { windowsHide: true, stdio: 'ignore' })
}

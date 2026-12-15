export function formatGnot(ugnot: number, decimals = 2): string {
  const gnot = ugnot / 1_000_000
  if (gnot >= 1000) {
    return `${gnot.toLocaleString('en-US', { maximumFractionDigits: decimals })} GNOT`
  }
  return `${gnot.toFixed(decimals)} GNOT`
}

export function formatShortHash(hash: string, prefix = 12): string {
  if (!hash) return '—'
  const clean = hash.replace(/^sha256:/, '')
  if (clean.length <= prefix + 4) return hash
  return `${hash.startsWith('sha256:') ? 'sha256:' : ''}${clean.slice(0, prefix)}…${clean.slice(-4)}`
}

export function formatShortAddr(addr: string): string {
  if (!addr) return '—'
  if (addr.length <= 16) return addr
  return `${addr.slice(0, 9)}…${addr.slice(-6)}`
}

export function formatUnixDate(unixSec: number): string {
  if (!unixSec) return '—'
  const d = new Date(unixSec * 1000)
  return d.toISOString().slice(0, 16).replace('T', ' ') + ' UTC'
}

export function formatDaysRemaining(expiresAt: number): string {
  const nowSec = Math.floor(Date.now() / 1000)
  const diff = expiresAt - nowSec
  if (diff <= 0) return 'Expired'
  const days = Math.floor(diff / 86400)
  if (days >= 1) return `${days}d left`
  const hrs = Math.max(1, Math.floor(diff / 3600))
  return `${hrs}h left`
}

export function shortPkgName(pkgPath: string): string {
  return pkgPath.replace(/^gno\.land\//, '')
}

export async function computeCommitHashHex(
  reporter: string,
  payload: string,
  salt: string,
): Promise<string> {
  const raw = `${reporter.trim()}:${payload}:${salt}`
  const data = new TextEncoder().encode(raw)
  const digest = await crypto.subtle.digest('SHA-256', data)
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

export function generateRandomSalt(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

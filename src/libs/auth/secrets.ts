import type { BetterAuthOptions } from 'better-auth/minimal'

// Preserve order: Better Auth writes with the first key and reads by version.
export function secretOptions(raw: string) {
  if (typeof raw !== 'string') return
  const secrets: NonNullable<BetterAuthOptions['secrets']> = []
  const versions = new Set<number>()
  for (const entry of raw.split(',')) {
    const match = /^(0|[1-9]\d*):(.+)$/.exec(entry.trim())
    if (!match) return
    const version = Number(match[1])
    const value = match[2].trim()
    if (!Number.isSafeInteger(version) || versions.has(version) || value.length < 32) return
    versions.add(version)
    secrets.push({ version, value })
  }

  // Version 1 is the original key for pre-rotation OAuth tokens with no version tag.
  return { secrets, secret: secrets.find((key) => key.version === 1)?.value }
}

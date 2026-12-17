// Limite oficial de upload de arquivos no BucketOWS.
// Sem imports propositalmente: next.config.ts carrega este módulo fora do bundle.
export const DEFAULT_MAX_UPLOAD_SIZE_MB = 2000
export const MIN_MAX_UPLOAD_SIZE_MB = 1
export const MAX_MAX_UPLOAD_SIZE_MB = 2000

export function parseMaxUploadSizeMb(raw: unknown): number | null {
  if (raw === undefined || raw === null) return null
  const text = String(raw).trim()
  if (!text) return null
  const parsed = Number(text)
  if (!Number.isFinite(parsed) || parsed < MIN_MAX_UPLOAD_SIZE_MB || parsed > MAX_MAX_UPLOAD_SIZE_MB) {
    return null
  }
  return parsed
}

export function getConfiguredMaxUploadMb(
  env: Record<string, string | undefined> =
    typeof process !== 'undefined' && process.env ? process.env : {},
): number {
  const fromCanonical = parseMaxUploadSizeMb(env.MAX_UPLOAD_SIZE_MB)
  if (fromCanonical !== null) return fromCanonical
  const fromPublic = parseMaxUploadSizeMb(env.NEXT_PUBLIC_MAX_UPLOAD_SIZE_MB)
  if (fromPublic !== null) return fromPublic
  return DEFAULT_MAX_UPLOAD_SIZE_MB
}

export const PROXY_MAX_UPLOAD_MB = getConfiguredMaxUploadMb()
export const PROXY_REQUEST_OVERHEAD_MB = 4
export const PROXY_MAX_UPLOAD_BYTES = PROXY_MAX_UPLOAD_MB * 1024 * 1024
export const PROXY_MAX_REQUEST_BYTES =
  (PROXY_MAX_UPLOAD_MB + PROXY_REQUEST_OVERHEAD_MB) * 1024 * 1024

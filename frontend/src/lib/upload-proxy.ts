import {
  DEFAULT_MAX_UPLOAD_SIZE_MB,
  MAX_MAX_UPLOAD_SIZE_MB,
  MIN_MAX_UPLOAD_SIZE_MB,
  PROXY_MAX_UPLOAD_MB,
} from './upload-limits'

let runtimeMaxUploadMbOverride: number | null = null

export function setRuntimeMaxUploadMb(mb: number | undefined): void {
  // Aceita somente a faixa canônica 1..2000 MiB.
  runtimeMaxUploadMbOverride =
    mb !== undefined &&
    Number.isFinite(mb) &&
    mb >= MIN_MAX_UPLOAD_SIZE_MB &&
    mb <= MAX_MAX_UPLOAD_SIZE_MB
      ? mb
      : null
}

export function getEffectiveMaxUploadMb(): number {
  return runtimeMaxUploadMbOverride ?? PROXY_MAX_UPLOAD_MB
}

// Served by the frontend itself (src/app/api/frontend-proxy/route.ts). Next.js
// route handlers win over the /api/* rewrite, so this answers only when /api/*
// reaches the frontend; a reverse proxy routing /api/ to port 5055 returns the API's 404.
export const FRONTEND_PROXY_PROBE_PATH = '/api/frontend-proxy'

export const PROXY_UPLOAD_DOCS_URL =
  'https://github.com/lfnovo/open-notebook/blob/main/docs/5-CONFIGURATION/reverse-proxy.md#upload-size-413-errors'

/** True for an empty or relative API URL, or one on the same origin as the page. */
export function apiSharesPageOrigin(apiUrl: string, pageOrigin: string): boolean {
  if (!apiUrl) return true
  try {
    return new URL(apiUrl, pageOrigin).origin === pageOrigin
  } catch {
    return false
  }
}

export async function probeFrontendProxy(
  apiUrl: string,
  pageOrigin: string,
  fetchFn: typeof fetch = fetch,
): Promise<{ viaProxy: boolean; maxUploadMb: number }> {
  if (!apiSharesPageOrigin(apiUrl, pageOrigin)) {
    return { viaProxy: false, maxUploadMb: PROXY_MAX_UPLOAD_MB }
  }
  try {
    const response = await fetchFn(`${apiUrl}${FRONTEND_PROXY_PROBE_PATH}`, { cache: 'no-store' })
    if (!response.ok) {
      return { viaProxy: false, maxUploadMb: PROXY_MAX_UPLOAD_MB }
    }
    let maxUploadMb = PROXY_MAX_UPLOAD_MB
    try {
      const data = (await response.json()) as { maxUploadMb?: unknown }
      const parsed = Number(data?.maxUploadMb)
      if (
        Number.isFinite(parsed) &&
        parsed >= MIN_MAX_UPLOAD_SIZE_MB &&
        parsed <= MAX_MAX_UPLOAD_SIZE_MB
      ) {
        maxUploadMb = parsed
      }
    } catch {
      // mantém fallback padrão se o corpo não for JSON
    }
    return { viaProxy: true, maxUploadMb }
  } catch {
    return { viaProxy: false, maxUploadMb: PROXY_MAX_UPLOAD_MB }
  }
}

/**
 * True when API requests go through the frontend's /api/* rewrite.
 */
export async function uploadsUseFrontendProxy(
  apiUrl: string,
  pageOrigin: string,
  fetchFn: typeof fetch = fetch,
): Promise<boolean> {
  const probed = await probeFrontendProxy(apiUrl, pageOrigin, fetchFn)
  return probed.viaProxy
}

/**
 * Files above the canonical per-file limit. The multipart/http overhead is
 * covered separately by proxyClientMaxBodySize (limit + PROXY_REQUEST_OVERHEAD_MB),
 * so a file of exactly MAX_UPLOAD_SIZE_MB is accepted.
 */
export function filesTooLargeForProxy(
  files: File[],
  maxUploadMb: number = PROXY_MAX_UPLOAD_MB,
): File[] {
  const effectiveMb =
    Number.isFinite(maxUploadMb) &&
    maxUploadMb >= MIN_MAX_UPLOAD_SIZE_MB &&
    maxUploadMb <= MAX_MAX_UPLOAD_SIZE_MB
      ? maxUploadMb
      : DEFAULT_MAX_UPLOAD_SIZE_MB
  const limitBytes = effectiveMb * 1024 * 1024
  return files.filter((file) => file.size > limitBytes)
}

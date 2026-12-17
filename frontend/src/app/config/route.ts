import { NextRequest, NextResponse } from 'next/server'
import { getConfiguredMaxUploadMb } from '@/lib/upload-limits'

// Basic hostname/IPv4 validation (letters, digits, dots, hyphens) plus a
// bracketed-IPv6-literal form. Host and X-Forwarded-Proto are client-
// controlled; behind a reverse proxy that forwards them untrusted, an
// unvalidated value here could redirect the browser's subsequent API
// traffic (including the auth bearer token - see lib/api/client.ts) to an
// attacker-chosen host. Reject anything that isn't syntactically a
// hostname/IP before it's used to build the URL the client will trust.
const HOSTNAME_PATTERN = /^[a-zA-Z0-9.-]+$/
const IPV6_LITERAL_PATTERN = /^\[[0-9a-fA-F:]+\]$/

function isValidHostname(hostname: string): boolean {
  return (
    hostname.length > 0 &&
    hostname.length <= 253 &&
    (HOSTNAME_PATTERN.test(hostname) || IPV6_LITERAL_PATTERN.test(hostname))
  )
}

// Strip the optional port from a Host header, keeping the hostname (with
// brackets for an IPv6 literal). Deliberately NOT `new URL()`: the URL
// parser would "helpfully" extract the host from userinfo/path payloads
// (e.g. `legit@evil.com` -> `evil.com`), defeating the strict validation
// below. A bracketed IPv6 literal (`[::1]` / `[::1]:5055`) can't be split
// on the first colon, so it's handled explicitly; everything else is a
// hostname/IPv4 where the first colon begins the port. Anything malformed
// returns null and falls back to localhost.
function extractHostname(hostHeader: string): string | null {
  if (hostHeader.startsWith('[')) {
    const end = hostHeader.indexOf(']')
    if (end === -1) return null
    const afterBracket = hostHeader.slice(end + 1)
    // Only an optional `:port` may follow the closing bracket.
    if (afterBracket !== '' && !/^:\d+$/.test(afterBracket)) return null
    return hostHeader.slice(0, end + 1) // includes the brackets
  }
  return hostHeader.split(':')[0]
}

/**
 * Runtime Configuration Endpoint
 *
 * This endpoint provides server-side environment variables to the client at runtime.
 * This solves the NEXT_PUBLIC_* limitation where variables are baked into the build.
 *
 * Environment Variables:
 * - API_URL: Where the browser/client should make API requests (public/external URL)
 * - INTERNAL_API_URL: Where Next.js server-side should proxy API requests (internal URL)
 *   Default: http://localhost:5055 (used by Next.js rewrites in next.config.ts)
 *
 * Why two different variables?
 * - API_URL: Used by browser clients, can be https://your-domain.com or http://server-ip:5055
 * - INTERNAL_API_URL: Used by Next.js rewrites for server-side proxying, typically http://localhost:5055
 *
 * Auto-detection logic for API_URL:
 * 1. If API_URL env var is set, use it (explicit override)
 * 2. Otherwise, detect from incoming HTTP request headers (zero-config)
 * 3. Fallback to localhost:5055 if detection fails
 *
 * This allows the same Docker image to work in different deployment scenarios.
 */
export async function GET(request: NextRequest) {
  const maxUploadMb = getConfiguredMaxUploadMb()
  // Priority 1: Check if API_URL is explicitly set
  const envApiUrl = process.env.API_URL || process.env.NEXT_PUBLIC_API_URL

  if (envApiUrl) {
    return NextResponse.json({
      apiUrl: envApiUrl,
      maxUploadMb,
    })
  }

  // BucketOWS (RG05-011): padrão seguro same-origin (/api via Next.js proxy/rewrites),
  // nunca expondo automaticamente :5055 quando a API é interna.
  const allowDevPortAutodetect =
    process.env.ALLOW_DIRECT_API_PORT_AUTODETECT === 'true' &&
    process.env.NODE_ENV !== 'production'
  if (!allowDevPortAutodetect) {
    return NextResponse.json({
      apiUrl: '/api',
      maxUploadMb,
    })
  }

  // Priority 2 (explícita em dev): Auto-detect from request headers
  try {
    const rawProto = request.headers.get('x-forwarded-proto') ||
                  request.nextUrl.protocol.replace(':', '') ||
                  'http'
    const proto = rawProto === 'https' ? 'https' : 'http'

    const hostHeader = request.headers.get('host')

    if (hostHeader) {
      const hostname = extractHostname(hostHeader)

      if (hostname && isValidHostname(hostname)) {
        const apiUrl = `${proto}://${hostname}:5055`
        console.log(`[runtime-config] Auto-detected dev API URL: ${apiUrl} (proto=${proto}, host=${hostHeader})`)
        return NextResponse.json({
          apiUrl,
          maxUploadMb,
        })
      }

      console.warn(`[runtime-config] Rejected malformed Host header, falling back to localhost: ${hostHeader}`)
    }
  } catch (error) {
    console.error('[runtime-config] Auto-detection failed:', error)
  }

  return NextResponse.json({
    apiUrl: 'http://localhost:5055',
    maxUploadMb,
  })
}

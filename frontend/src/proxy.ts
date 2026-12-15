import { NextResponse } from 'next/server'
import type { NextRequest } from 'next/server'

function generateNonce(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  let binary = ''
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i])
  }
  return btoa(binary)
}

function normalizePath(rawPath: string): string {
  let decoded = rawPath
  for (let i = 0; i < 3; i++) {
    try {
      const next = decodeURIComponent(decoded)
      if (next === decoded) break
      decoded = next
    } catch {
      break
    }
  }
  const collapsed = decoded.replace(/\\/g, '/').replace(/\/+/g, '/')
  const segments: string[] = []
  for (const seg of collapsed.split('/')) {
    if (!seg || seg === '.') continue
    if (seg === '..') {
      segments.pop()
      continue
    }
    segments.push(seg)
  }
  return '/' + segments.join('/')
}

export function proxy(request: NextRequest) {
  const normalizedPath = normalizePath(request.nextUrl.pathname)

  // Bloqueio estrito contra exposição externa de rotas internas do backend via rewrite /api/*
  if (/^\/api(?:\/v\d+)?\/internal(?:\/|$)/i.test(normalizedPath)) {
    return NextResponse.json(
      { detail: 'Acesso externo a rotas internas é proibido.' },
      { status: 403 }
    )
  }

  // Para chamadas /api/*, encaminha marcador indicando origem via proxy web público
  // e remove cabeçalhos exclusivos de coordenação interna contra falsificação externa
  if (normalizedPath === '/api' || normalizedPath.startsWith('/api/')) {
    const apiHeaders = new Headers(request.headers)
    apiHeaders.set('x-bucketows-via-web-proxy', '1')
    apiHeaders.delete('x-backup-coord-token')
    apiHeaders.delete('x-backup-owner-token')
    apiHeaders.delete('x-backup-fencing-token')
    return NextResponse.next({ request: { headers: apiHeaders } })
  }

  // Redirect root to library (ou notebooks conforme fluxo legado)
  if (normalizedPath === '/') {
    return NextResponse.redirect(new URL('/library', request.url))
  }

  const nonce = generateNonce()
  const isDev = process.env.NODE_ENV !== 'production'
  const scriptSrc = isDev
    ? `script-src 'self' 'nonce-${nonce}' 'unsafe-eval'`
    : `script-src 'self' 'nonce-${nonce}'`

  const rawConfiguredApi = process.env.API_URL || process.env.NEXT_PUBLIC_API_URL || ''
  let connectSrc = "connect-src 'self'"
  if (rawConfiguredApi && /^https?:\/\//i.test(rawConfiguredApi.trim())) {
    try {
      const apiOrigin = new URL(rawConfiguredApi.trim()).origin
      connectSrc = `connect-src 'self' ${apiOrigin}`
    } catch {
      // ignora URL malformada
    }
  }

  const csp = [
    "default-src 'self'",
    scriptSrc,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    connectSrc,
    "media-src 'self' blob:",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "object-src 'none'",
  ].join('; ')

  const requestHeaders = new Headers(request.headers)
  requestHeaders.set('x-nonce', nonce)
  requestHeaders.set('Content-Security-Policy', csp)

  const response = NextResponse.next({
    request: { headers: requestHeaders },
  })
  response.headers.set('Content-Security-Policy', csp)
  response.headers.set('X-Content-Type-Options', 'nosniff')
  response.headers.set('X-Frame-Options', 'DENY')
  response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin')
  response.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()')
  return response
}

export const config = {
  matcher: [
    '/((?!_next/static|_next/image|favicon.ico).*)',
  ],
}

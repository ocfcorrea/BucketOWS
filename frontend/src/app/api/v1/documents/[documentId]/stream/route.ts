import { NextRequest } from 'next/server'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const FORWARDED_REQUEST_HEADERS = [
  'cookie',
  'authorization',
  'accept',
  'range',
  'if-range',
  'referer',
  'origin',
  'sec-fetch-site',
]

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

function jsonError(status: number, detail: string): Response {
  return Response.json({ detail }, { status, headers: { 'Cache-Control': 'no-store' } })
}

function internalApiBaseUrl(): string | null {
  const raw = (process.env.INTERNAL_API_URL || 'http://localhost:5055').trim()
  if (!/^https?:\/\//i.test(raw)) return null
  try {
    const parsed = new URL(raw)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
    return raw.replace(/\/+$/, '')
  } catch {
    return null
  }
}

const DOCUMENT_ID_RE = /^[A-Za-z0-9:_-]{1,128}$/

async function proxyStream(request: NextRequest, method: 'GET' | 'HEAD'): Promise<Response> {
  const rawId = request.nextUrl.pathname.split('/').filter(Boolean).slice(-2)[0] || ''
  let documentId = rawId
  try {
    documentId = decodeURIComponent(rawId)
  } catch {
    return jsonError(400, 'Identificador de documento inválido.')
  }
  if (!DOCUMENT_ID_RE.test(documentId)) {
    return jsonError(400, 'Identificador de documento inválido.')
  }
  const apiBase = internalApiBaseUrl()
  if (!apiBase) {
    return jsonError(503, 'Configuração interna da API inválida para streaming de mídia.')
  }
  const upstreamUrl = `${apiBase}/api/v1/documents/${encodeURIComponent(documentId)}/stream`
  const outgoing = new Headers()
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const value = request.headers.get(name)
    if (value !== null) outgoing.set(name, value)
  }
  try {
    const upstreamResponse = await fetch(upstreamUrl, {
      method,
      headers: outgoing,
      redirect: 'manual',
      cache: 'no-store',
    })
    const responseHeaders = new Headers()
    upstreamResponse.headers.forEach((value, key) => {
      const lower = key.toLowerCase()
      if (HOP_BY_HOP_HEADERS.has(lower)) return
      // Preserva Content-Length/Content-Range exatos do upstream (essenciais para Range/HEAD).
      responseHeaders.append(key, value)
    })
    responseHeaders.set('Cache-Control', 'private, no-store')
    if (lowerIsError(upstreamResponse.status)) {
      // Para erros, devolve JSON seguro sem vazar stack; preserva cabeçalhos de Range em 416.
      let detail = 'Falha ao obter mídia.'
      try {
        const body = await upstreamResponse.json()
        if (typeof body?.detail === 'string') detail = body.detail
      } catch {
        // mantém detalhe padrão
      }
      const errorHeaders: Record<string, string> = { 'Cache-Control': 'no-store' }
      for (const name of ['content-range', 'accept-ranges']) {
        const value = upstreamResponse.headers.get(name)
        if (value) errorHeaders[name] = value
      }
      return Response.json({ detail }, { status: upstreamResponse.status, headers: errorHeaders })
    }
    return new Response(method === 'HEAD' ? null : upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: responseHeaders,
    })
  } catch (error) {
    const reason = error instanceof Error ? error.name : 'Erro desconhecido'
    return jsonError(502, `Falha ao encaminhar streaming para a API interna (${reason}).`)
  }
}

function lowerIsError(status: number): boolean {
  return status >= 400
}

export async function GET(request: NextRequest): Promise<Response> {
  return proxyStream(request, 'GET')
}

export async function HEAD(request: NextRequest): Promise<Response> {
  return proxyStream(request, 'HEAD')
}

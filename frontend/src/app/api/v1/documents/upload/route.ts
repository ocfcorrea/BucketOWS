import { NextRequest } from 'next/server'
import {
  getConfiguredMaxUploadMb,
  PROXY_REQUEST_OVERHEAD_MB,
} from '@/lib/upload-limits'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const ALLOWED_UPLOAD_QUERY_PARAMS = new Set([
  'library_id',
  'folder_id',
  'title',
  'classification',
  'filename',
])

const FORWARDED_REQUEST_HEADERS = [
  'cookie',
  'authorization',
  'x-csrf-token',
  'content-type',
  'content-length',
  'accept',
  'origin',
  'referer',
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

function jsonError(status: number, detail: string, extraHeaders?: Record<string, string>): Response {
  return Response.json(
    { detail },
    { status, headers: { 'Cache-Control': 'no-store', ...(extraHeaders || {}) } },
  )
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

export async function POST(request: NextRequest): Promise<Response> {
  const contentType = (request.headers.get('content-type') || '').toLowerCase()
  const isMultipart = contentType.startsWith('multipart/form-data')
  const maxUploadMb = getConfiguredMaxUploadMb()
  const maxRequestBytes =
    (maxUploadMb + (isMultipart ? PROXY_REQUEST_OVERHEAD_MB : 0)) * 1024 * 1024
  const declaredLength = request.headers.get('content-length')
  if (declaredLength) {
    const parsedLength = Number(declaredLength)
    if (Number.isFinite(parsedLength) && parsedLength > maxRequestBytes) {
      return jsonError(
        413,
        `Upload rejeitado pelo proxy do frontend: o corpo excede o limite máximo permitido de ${maxRequestBytes} bytes (limite de arquivo: ${maxUploadMb} MiB).`,
      )
    }
  }
  if (!request.body) {
    return jsonError(400, 'Requisição de upload sem corpo.')
  }

  const apiBase = internalApiBaseUrl()
  if (!apiBase) {
    return jsonError(503, 'Configuração interna da API inválida para proxy de upload.')
  }

  const upstreamUrl = new URL(
    isMultipart
      ? `${apiBase}/api/v1/documents/upload`
      : `${apiBase}/api/v1/documents/upload/stream`,
  )
  if (!isMultipart) {
    for (const [key, value] of request.nextUrl.searchParams.entries()) {
      if (ALLOWED_UPLOAD_QUERY_PARAMS.has(key)) {
        upstreamUrl.searchParams.append(key, value)
      }
    }
  }

  const outgoing = new Headers()
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const value = request.headers.get(name)
    if (value !== null) outgoing.set(name, value)
  }
  if (!outgoing.get('content-type')) {
    outgoing.set('content-type', isMultipart ? 'multipart/form-data' : 'application/octet-stream')
  }
  const publicHost = request.headers.get('host')
  if (publicHost) {
    outgoing.set('x-forwarded-host', publicHost)
  }
  const forwardedProto =
    request.headers.get('x-forwarded-proto')?.split(',')[0]?.trim() ||
    request.nextUrl.protocol.replace(':', '')
  if (forwardedProto === 'http' || forwardedProto === 'https') {
    outgoing.set('x-forwarded-proto', forwardedProto)
  }

  try {
    const upstreamResponse = await fetch(upstreamUrl, {
      method: 'POST',
      headers: outgoing,
      body: request.body,
      redirect: 'manual',
      cache: 'no-store',
      duplex: 'half',
    } as RequestInit & { duplex: 'half' })

    const responseHeaders = new Headers()
    upstreamResponse.headers.forEach((value, key) => {
      const lower = key.toLowerCase()
      if (HOP_BY_HOP_HEADERS.has(lower)) return
      responseHeaders.append(key, value)
    })
    responseHeaders.set('Cache-Control', 'no-store')
    return new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: responseHeaders,
    })
  } catch (error) {
    if (request.signal.aborted) {
      return jsonError(400, 'Upload interrompido antes da conclusão.')
    }
    const reason = error instanceof Error ? error.name : 'Erro desconhecido'
    return jsonError(502, `Falha ao encaminhar upload para a API interna (${reason}).`)
  }
}

import type { NextRequest } from 'next/server'

function resolveMaxSseRequestBytes(): number {
  const raw = process.env.SSE_MAX_BODY_BYTES
  if (raw === undefined || raw.trim() === '') {
    return 128 * 1024
  }
  const parsed = Number(raw.trim())
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return 128 * 1024
  }
  return parsed
}

const INTERNAL_API_URL = process.env.INTERNAL_API_URL || 'http://localhost:5055'
export const MAX_SSE_REQUEST_BYTES = resolveMaxSseRequestBytes()

const SSE_HEADERS = {
  'Content-Type': 'text/event-stream; charset=utf-8',
  'Cache-Control': 'no-store, no-transform',
  Connection: 'keep-alive',
  'X-Accel-Buffering': 'no',
}

class PayloadTooLargeError extends Error {}

async function readBoundedBody(req: NextRequest, maxBytes: number): Promise<string> {
  const declaredLen = req.headers.get('content-length')
  if (declaredLen !== null) {
    const n = Number(declaredLen)
    if (Number.isFinite(n) && n > maxBytes) {
      throw new PayloadTooLargeError(`Payload SSE excede o limite de ${maxBytes} bytes.`)
    }
  }
  if (!req.body) {
    return ''
  }
  const reader = req.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (value) {
        total += value.byteLength
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined)
          throw new PayloadTooLargeError(`Payload chunked SSE excede o limite de ${maxBytes} bytes.`)
        }
        chunks.push(value)
      }
    }
  } finally {
    reader.releaseLock()
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const ch of chunks) {
    merged.set(ch, offset)
    offset += ch.byteLength
  }
  return new TextDecoder().decode(merged)
}

export async function sseProxy(req: NextRequest, upstreamPath: string) {
  let body: string
  try {
    body = await readBoundedBody(req, MAX_SSE_REQUEST_BYTES)
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return Response.json({ detail: err.message }, { status: 413 })
    }
    throw err
  }

  const cookie = req.headers.get('cookie')
  const csrf = req.headers.get('x-csrf-token')
  const auth = req.headers.get('authorization')
  const origin = req.headers.get('origin')
  const referer = req.headers.get('referer')
  const xff = req.headers.get('x-forwarded-for')
  const xRealIp = req.headers.get('x-real-ip')
  const xfHost = req.headers.get('x-forwarded-host')
  const xfProto = req.headers.get('x-forwarded-proto')

  let upstream: Response
  try {
    upstream = await fetch(`${INTERNAL_API_URL}${upstreamPath}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-bucketows-via-web-proxy': '1',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
        ...(auth ? { Authorization: auth } : {}),
        ...(origin ? { Origin: origin } : {}),
        ...(referer ? { Referer: referer } : {}),
        ...(xff ? { 'X-Forwarded-For': xff } : {}),
        ...(xRealIp ? { 'X-Real-IP': xRealIp } : {}),
        ...(xfHost ? { 'X-Forwarded-Host': xfHost } : {}),
        ...(xfProto ? { 'X-Forwarded-Proto': xfProto } : {}),
        Accept: 'text/event-stream',
      },
      body,
      cache: 'no-store',
      signal: req.signal,
    })
  } catch (err) {
    if (req.signal.aborted) {
      return new Response('', { status: 200, headers: SSE_HEADERS })
    }
    throw err
  }

  if (!upstream.ok || !upstream.body) {
    return new Response(upstream.body, {
      status: upstream.status,
      headers: {
        'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
        'Cache-Control': 'no-store',
      },
    })
  }

  return new Response(upstream.body, {
    status: 200,
    headers: SSE_HEADERS,
  })
}

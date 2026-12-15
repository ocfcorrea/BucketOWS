import { describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'
import { MAX_SSE_REQUEST_BYTES, sseProxy } from './_sse-proxy'

describe('sseProxy', () => {
  it('permite payload válido abaixo do limite', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response('data: {"type":"done"}\n\n', {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      })
    )
    vi.stubGlobal('fetch', fetchMock)
    try {
      const req = new NextRequest('http://localhost:3000/api/v1/chats/execute/stream', {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'http://localhost:3000' },
        body: JSON.stringify({ session_id: 'chat:1', question: 'Olá?' }),
      })
      const resp = await sseProxy(req, '/api/v1/chats/execute/stream')
      expect(resp.status).toBe(200)
      expect(fetchMock).toHaveBeenCalledOnce()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('rejeita com 413 quando Content-Length excede MAX_SSE_REQUEST_BYTES', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    try {
      const req = new NextRequest('http://localhost:3000/api/v1/chats/execute/stream', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': String(MAX_SSE_REQUEST_BYTES + 1024),
        },
        body: '{}',
      })
      const resp = await sseProxy(req, '/api/v1/chats/execute/stream')
      expect(resp.status).toBe(413)
      expect(fetchMock).not.toHaveBeenCalled()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('rejeita com 413 payload chunked sem Content-Length acima de MAX_SSE_REQUEST_BYTES', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    try {
      const chunk = new Uint8Array(64 * 1024).fill(65)
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(chunk)
          controller.enqueue(chunk)
          controller.enqueue(chunk) // 192 KiB > 128 KiB
          controller.close()
        },
      })
      const req = new NextRequest('http://localhost:3000/api/v1/chats/execute/stream', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: stream,
        duplex: 'half',
      } as unknown as ConstructorParameters<typeof NextRequest>[1])
      const resp = await sseProxy(req, '/api/v1/chats/execute/stream')
      expect(resp.status).toBe(413)
      expect(fetchMock).not.toHaveBeenCalled()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('rejeita SSE_MAX_BODY_BYTES inválido (128KiB, 0, -1, Infinity) retornando ao padrão 128 KiB e força Cache-Control no-store', async () => {
    const prevEnv = process.env.SSE_MAX_BODY_BYTES
    const fetchMock = vi.fn().mockResolvedValue(
      new Response('data: {"type":"done"}\n\n', {
        status: 200,
        headers: { 'content-type': 'text/event-stream', 'cache-control': 'public, max-age=60' },
      })
    )
    vi.stubGlobal('fetch', fetchMock)
    try {
      for (const bad of ['128KiB', '0', '-5', 'Infinity', 'NaN']) {
        process.env.SSE_MAX_BODY_BYTES = bad
        vi.resetModules()
        const mod = await import('./_sse-proxy')
        expect(mod.MAX_SSE_REQUEST_BYTES).toBe(128 * 1024)
      }
      process.env.SSE_MAX_BODY_BYTES = '65536'
      vi.resetModules()
      const mod = await import('./_sse-proxy')
      expect(mod.MAX_SSE_REQUEST_BYTES).toBe(65536)

      const req = new NextRequest('http://localhost:3000/api/v1/chats/execute/stream', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-forwarded-for': '198.51.100.21, 10.99.0.10',
          'x-real-ip': '198.51.100.21',
          'x-forwarded-proto': 'https',
        },
        body: '{}',
      })
      const resp = await mod.sseProxy(req, '/api/v1/chats/execute/stream')
      expect(resp.headers.get('cache-control')).toContain('no-store')
      const upstreamCall = fetchMock.mock.calls.at(-1)
      const upstreamHeaders = (upstreamCall?.[1]?.headers || {}) as Record<string, string>
      expect(upstreamHeaders['x-bucketows-via-web-proxy']).toBe('1')
      expect(upstreamHeaders['X-Forwarded-For']).toBe('198.51.100.21, 10.99.0.10')
      expect(upstreamHeaders['X-Real-IP']).toBe('198.51.100.21')
      expect(upstreamHeaders['X-Forwarded-Proto']).toBe('https')
    } finally {
      if (prevEnv === undefined) {
        delete process.env.SSE_MAX_BODY_BYTES
      } else {
        process.env.SSE_MAX_BODY_BYTES = prevEnv
      }
      vi.resetModules()
      vi.unstubAllGlobals()
    }
  })
})

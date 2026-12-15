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
})

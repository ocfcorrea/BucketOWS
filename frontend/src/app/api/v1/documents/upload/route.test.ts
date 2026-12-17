import { NextRequest } from 'next/server'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { POST } from './route'

afterEach(() => {
  vi.unstubAllGlobals()
  delete process.env.INTERNAL_API_URL
  delete process.env.MAX_UPLOAD_SIZE_MB
})

describe('streaming upload proxy route', () => {
  it('streams raw upload bodies to the fixed internal streaming endpoint with auth headers', async () => {
    process.env.INTERNAL_API_URL = 'http://bucketows-api:5055'
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        new Response(JSON.stringify({ quarantine: { status: 'approved' } }), {
          status: 201,
          headers: { 'content-type': 'application/json' },
        }),
      )
    vi.stubGlobal('fetch', fetchMock)
    const request = new NextRequest(
      'http://app.example/api/v1/documents/upload?library_id=library%3A1&filename=video.bin&ignored=1',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/octet-stream',
          'content-length': '4',
          cookie: 'bucketows_session=abc; bucketows_csrf=csrf-cookie',
          'x-csrf-token': 'csrf-token',
          host: 'app.example',
          origin: 'http://app.example',
        },
        body: 'data',
      },
    )
    const response = await POST(request)
    expect(response.status).toBe(201)
    expect(response.headers.get('cache-control')).toBe('no-store')
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0] as [URL, RequestInit & { duplex?: string }]
    expect(url.toString()).toBe(
      'http://bucketows-api:5055/api/v1/documents/upload/stream?library_id=library%3A1&filename=video.bin',
    )
    expect(init.method).toBe('POST')
    expect(init.duplex).toBe('half')
    const headers = new Headers(init.headers)
    expect(headers.get('cookie')).toContain('bucketows_session=abc')
    expect(headers.get('x-csrf-token')).toBe('csrf-token')
    expect(headers.get('x-forwarded-host')).toBe('app.example')
    expect(headers.get('x-forwarded-proto')).toBe('http')
    expect(headers.get('content-length')).toBe('4')
  })

  it('keeps legacy multipart uploads working through the same origin route', async () => {
    process.env.INTERNAL_API_URL = 'http://bucketows-api:5055'
    const fetchMock = vi
      .fn()
      .mockResolvedValue(new Response('{}', { status: 201, headers: { 'content-type': 'application/json' } }))
    vi.stubGlobal('fetch', fetchMock)
    const request = new NextRequest('http://app.example/api/v1/documents/upload', {
      method: 'POST',
      headers: { 'content-type': 'multipart/form-data; boundary=abc' },
      body: '--abc--',
    })
    const response = await POST(request)
    expect(response.status).toBe(201)
    const [url] = fetchMock.mock.calls[0] as [URL]
    expect(url.toString()).toBe('http://bucketows-api:5055/api/v1/documents/upload')
  })

  it('rejects declared oversized bodies before streaming to the API', async () => {
    process.env.INTERNAL_API_URL = 'http://bucketows-api:5055'
    process.env.MAX_UPLOAD_SIZE_MB = '1'
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    const request = new NextRequest(
      'http://app.example/api/v1/documents/upload?library_id=lib&filename=big.bin',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/octet-stream',
          'content-length': String(1024 * 1024 + 1),
        },
        body: 'x',
      },
    )
    const response = await POST(request)
    expect(response.status).toBe(413)
    expect(fetchMock).not.toHaveBeenCalled()
    expect((await response.json()).detail).toContain('limite máximo')
  })
})

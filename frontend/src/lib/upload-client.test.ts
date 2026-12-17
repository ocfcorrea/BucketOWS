import { describe, expect, it } from 'vitest'
import {
  UPLOAD_STAGE_LABELS,
  UploadRequestError,
  describeUploadError,
  formatBytes,
  formatEta,
  formatTransferRate,
  uploadDocumentStreaming,
} from './upload-client'

describe('upload progress and error helpers', () => {
  it('formats bytes, speed and remaining time', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(1024)).toBe('1.00 KiB')
    expect(formatBytes(2000 * 1024 * 1024)).toBe('1.95 GiB')
    expect(formatTransferRate(1024 * 1024)).toBe('1.00 MiB/s')
    expect(formatEta(0)).toBe('0s')
    expect(formatEta(125)).toBe('2m 05s')
    expect(formatEta(null)).toBe('—')
  })

  it('distinguishes every upload stage label', () => {
    for (const stage of [
      'sending',
      'integrity',
      'quarantine',
      'antivirus',
      'approved',
      'rejected',
      'awaiting_processing',
      'processing',
      'completed',
      'failed',
    ] as const) {
      expect(UPLOAD_STAGE_LABELS[stage]).toBeTruthy()
    }
  })

  it('maps specific causes instead of a generic quarantine message', () => {
    expect(describeUploadError(new UploadRequestError('too big', { status: 413, detail: '413' }), 2000)).toContain('413')
    expect(describeUploadError(new UploadRequestError('', { status: 401 }), 2000)).toContain('Sessão expirada')
    expect(describeUploadError(new UploadRequestError('', { status: 403 }), 2000)).toContain('permissão')
    expect(describeUploadError(new UploadRequestError('', { status: 422, detail: 'ZIP bomb' }), 2000)).toContain('ZIP bomb')
    expect(describeUploadError(new UploadRequestError('', { status: 429 }), 2000)).toContain('simultâneos')
    expect(describeUploadError(new UploadRequestError('', { status: 503 }), 2000)).toContain('suspensos')
    expect(describeUploadError(new UploadRequestError('', { status: 507 }), 2000)).toContain('insuficiente')
    expect(describeUploadError(new UploadRequestError('', { code: 'abort' }), 2000)).toContain('cancelado')
    expect(describeUploadError(new UploadRequestError('', { code: 'timeout' }), 2000)).toContain('Tempo limite')
    expect(describeUploadError(new TypeError('fetch failed'), 2000)).toContain('rede')
  })

  it('streams the raw file through XHR with CSRF and progress events', async () => {
    const originalXhr = globalThis.XMLHttpRequest
    class FakeXHR {
      static last: FakeXHR | null = null
      upload: {
        onloadstart: (() => void) | null
        onprogress: ((event: { loaded: number; total: number; lengthComputable: boolean }) => void) | null
        onload: (() => void) | null
      } = { onloadstart: null, onprogress: null, onload: null }
      onload: (() => void) | null = null
      onerror: (() => void) | null = null
      onabort: (() => void) | null = null
      ontimeout: (() => void) | null = null
      status = 201
      statusText = 'Created'
      responseText = JSON.stringify({ quarantine: { status: 'approved' }, upload: { bytes: 3, sha256: 'abc' } })
      timeout = 0
      withCredentials = false
      headers: Record<string, string> = {}
      method = ''
      url = ''
      constructor() {
        FakeXHR.last = this
      }
      open(method: string, url: string) {
        this.method = method
        this.url = url
      }
      setRequestHeader(key: string, value: string) {
        this.headers[key] = value
      }
      send() {
        this.upload.onloadstart?.()
        this.upload.onprogress?.({ lengthComputable: true, loaded: 2, total: 4 })
        this.upload.onload?.()
        this.onload?.()
      }
      abort() {
        this.onabort?.()
      }
      addEventListener() {}
    }
    ;(globalThis as unknown as { XMLHttpRequest: typeof XMLHttpRequest }).XMLHttpRequest =
      FakeXHR as unknown as typeof XMLHttpRequest
    try {
      const progress: Array<{ stage: string; percent: number }> = []
      const file = new File(['abc'], 'grande.bin', { type: 'application/octet-stream' })
      const result = await uploadDocumentStreaming({
        apiBaseUrl: 'https://bucketows.invalid',
        file,
        libraryId: 'library:1',
        csrfToken: 'csrf-123',
        onProgress: (snap) => progress.push({ stage: snap.stage, percent: snap.percent }),
      })
      expect(result.quarantine?.status).toBe('approved')
      const xhr = FakeXHR.last!
      expect(xhr.method).toBe('POST')
      expect(xhr.url).toBe(
        'https://bucketows.invalid/api/v1/documents/upload?library_id=library%3A1&filename=grande.bin',
      )
      expect(xhr.withCredentials).toBe(true)
      expect(xhr.headers['X-CSRF-Token']).toBe('csrf-123')
      expect(xhr.headers['Content-Type']).toBe('application/octet-stream')
      expect(progress.some((entry) => entry.stage === 'sending')).toBe(true)
      expect(progress.some((entry) => entry.stage === 'integrity')).toBe(true)
    } finally {
      ;(globalThis as unknown as { XMLHttpRequest: typeof XMLHttpRequest }).XMLHttpRequest = originalXhr
    }
  })
})

import { describe, expect, it } from 'vitest'
import { assertSafeApiRequestUrl } from './client'

describe('assertSafeApiRequestUrl (mitigação defensiva CVE-2026-151520)', () => {
  it('permite caminhos relativos e esquemas http/https', () => {
    expect(() => assertSafeApiRequestUrl('/v1/documents', '/api')).not.toThrow()
    expect(() => assertSafeApiRequestUrl('v1/auth/me', 'https://bucket.ows/api')).not.toThrow()
    expect(() => assertSafeApiRequestUrl('http://localhost:5055/api/v1/health')).not.toThrow()
    expect(() => assertSafeApiRequestUrl('HTTPS://bucket.ows/api/v1/health')).not.toThrow()
  })

  it('bloqueia esquemas data:, DATA:, data:// e javascript: de forma case-insensitive', () => {
    expect(() => assertSafeApiRequestUrl('data:text/plain;base64,SGVsbG8=')).toThrow(/Esquema de URL/)
    expect(() => assertSafeApiRequestUrl('DATA:text/plain;base64,SGVsbG8=')).toThrow(/Esquema de URL/)
    expect(() => assertSafeApiRequestUrl('DaTa://,payload')).toThrow(/Esquema de URL/)
    expect(() => assertSafeApiRequestUrl('javascript:alert(1)')).toThrow(/Esquema de URL/)
    expect(() => assertSafeApiRequestUrl('/v1/documents', 'DATA://evil')).toThrow(/Esquema de URL/)
    expect(() => assertSafeApiRequestUrl('//evil.example/api')).toThrow(/Esquema relativo/)
  })
})

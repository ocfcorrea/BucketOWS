import axios, { AxiosResponse } from 'axios'
import { getApiUrl } from '@/lib/config'
import { getCsrfToken } from '@/lib/auth-token'

const DEFAULT_API_TIMEOUT_MS = 600000
const rawTimeout = process.env.NEXT_PUBLIC_API_TIMEOUT_MS
const parsedTimeout = rawTimeout && rawTimeout.trim() !== '' ? Number(rawTimeout) : NaN
const apiTimeout =
  Number.isFinite(parsedTimeout) && parsedTimeout >= 0
    ? parsedTimeout
    : DEFAULT_API_TIMEOUT_MS

export const API_TIMEOUT_MS = apiTimeout

const SCHEME_PATTERN = /^([a-zA-Z][a-zA-Z\d+.-]*):/

/**
 * Mitigação defensiva contra CVE-2026-151520 (SNYK-JS-AXIOS-24427179):
 * rejeita esquemas não permitidos (ex.: `data:`, `DATA:`, `data://`, `javascript:`)
 * de forma case-insensitive antes de encaminhar requisições ao Axios.
 */
export function assertSafeApiRequestUrl(url?: string, baseURL?: string): void {
  for (const candidate of [url, baseURL]) {
    if (!candidate) continue
    const trimmed = candidate.trim()
    if (!trimmed) continue
    if (trimmed.startsWith('//')) {
      throw new Error('Esquema relativo de protocolo não permitido em requisições da API.')
    }
    const match = SCHEME_PATTERN.exec(trimmed)
    if (match) {
      const scheme = match[1].toLowerCase()
      if (scheme !== 'http' && scheme !== 'https') {
        throw new Error(`Esquema de URL não permitido em requisições da API: ${scheme}:`)
      }
    }
  }
}

export const apiClient = axios.create({
  timeout: apiTimeout,
  headers: {
    'Content-Type': 'application/json',
  },
  withCredentials: true,
})

apiClient.interceptors.request.use(async (config) => {
  if (!config.baseURL) {
    const apiUrl = await getApiUrl()
    config.baseURL = `${apiUrl}/api`
  }
  assertSafeApiRequestUrl(config.url, config.baseURL)

  const method = (config.method || 'get').toLowerCase()
  if (['post', 'put', 'patch', 'delete'].includes(method)) {
    const csrf = getCsrfToken()
    if (csrf) {
      config.headers['X-CSRF-Token'] = csrf
    }
  }

  if (config.data instanceof FormData) {
    delete config.headers['Content-Type']
  } else if (['post', 'put', 'patch'].includes(method)) {
    config.headers['Content-Type'] = 'application/json'
  }

  return config
})

apiClient.interceptors.response.use(
  (response: AxiosResponse) => response,
  async (error) => {
    const status = error.response?.status
    if (status === 401 && typeof window !== 'undefined') {
      if (window.location.pathname !== '/login') {
        try {
          const apiUrl = await getApiUrl()
          const meCheck = await fetch(`${apiUrl}/api/v1/auth/me`, {
            method: 'GET',
            credentials: 'include',
            headers: { 'Cache-Control': 'no-store' },
          })
          if (meCheck.status === 401) {
            window.location.href = '/login'
          }
        } catch {
          // Em erro de rede transitório, não descarta sessão silenciosamente
        }
      }
    }
    return Promise.reject(error)
  }
)

export default apiClient

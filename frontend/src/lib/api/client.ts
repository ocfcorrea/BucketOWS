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
      const reqUrl = String(error.config?.url || '')
      // Evita deslogar em loop se a falha veio de rota legada/incompatível ou da própria tela de login
      const isV1OrMe = reqUrl.includes('/v1/') || reqUrl.includes('/auth/')
      if (isV1OrMe && window.location.pathname !== '/login') {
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

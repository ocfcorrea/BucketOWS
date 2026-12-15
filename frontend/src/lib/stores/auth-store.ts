import { create } from 'zustand'
import { getApiUrl } from '@/lib/config'
import { getCsrfToken } from '@/lib/auth-token'

export interface AuthUser {
  id: string
  username: string
  full_name: string
  email?: string | null
  mfa_enabled?: boolean
  preferences?: Record<string, string>
}

interface AuthState {
  isAuthenticated: boolean
  user: AuthUser | null
  permissions: string[]
  isLoading: boolean
  error: string | null
  lastAuthCheck: number | null
  isCheckingAuth: boolean
  authInitialized: boolean
  hasHydrated: boolean
  authRequired: boolean | null
  bootstrapRequired: boolean
  bootstrapTokenRequired: boolean
  authGeneration: number
  setHasHydrated: (state: boolean) => void
  invalidateAuthGeneration: () => void
  checkAuthRequired: () => Promise<boolean>
  bootstrapSuperadmin: (
    username: string,
    fullName: string,
    password: string,
    email?: string,
    bootstrapToken?: string
  ) => Promise<boolean>
  login: (username: string, password: string, totpCode?: string) => Promise<boolean>
  logout: () => Promise<boolean>
  checkAuth: () => Promise<boolean>
}

export const useAuthStore = create<AuthState>()((set, get) => ({
  isAuthenticated: false,
  user: null,
  permissions: [],
  isLoading: false,
  error: null,
  lastAuthCheck: null,
  isCheckingAuth: false,
  authInitialized: false,
  hasHydrated: true,
  authRequired: true,
  bootstrapRequired: false,
  bootstrapTokenRequired: false,
  authGeneration: 0,

  setHasHydrated: (state: boolean) => set({ hasHydrated: state }),
  invalidateAuthGeneration: () =>
    set((s) => ({
      authGeneration: s.authGeneration + 1,
      isAuthenticated: false,
      user: null,
      permissions: [],
      lastAuthCheck: null,
      isCheckingAuth: false,
      authInitialized: true,
    })),

  checkAuthRequired: async () => {
    try {
      const apiUrl = await getApiUrl()
      const resp = await fetch(`${apiUrl}/api/v1/auth/status`, {
        method: 'GET',
        credentials: 'include',
        headers: { 'Cache-Control': 'no-store' },
      })
      if (!resp.ok) {
        set({ authRequired: true })
        return true
      }
      const data = await resp.json()
      set({
        authRequired: true,
        bootstrapRequired: Boolean(data.bootstrap_required),
        bootstrapTokenRequired: Boolean(data.bootstrap_token_required),
      })
      return true
    } catch {
      set({
        error: 'Não foi possível conectar ao servidor BucketOWS.',
        authRequired: null,
      })
      throw new Error('Falha de conexão com a API')
    }
  },

  bootstrapSuperadmin: async (username, fullName, password, email, bootstrapToken) => {
    set({ isLoading: true, error: null })
    try {
      const apiUrl = await getApiUrl()
      const resp = await fetch(`${apiUrl}/api/v1/auth/bootstrap`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username,
          full_name: fullName,
          password,
          email: email || null,
          bootstrap_token: bootstrapToken || null,
        }),
      })
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}))
        set({
          error: err.detail || 'Não foi possível criar o superadministrador inicial.',
          isLoading: false,
        })
        return false
      }
      set({ bootstrapRequired: false, isLoading: false, error: null })
      return await get().login(username, password)
    } catch {
      set({
        error: 'Erro de comunicação durante a inicialização.',
        isLoading: false,
      })
      return false
    }
  },

  login: async (username: string, password: string, totpCode?: string) => {
    set({ isLoading: true, error: null })
    try {
      const apiUrl = await getApiUrl()
      const response = await fetch(`${apiUrl}/api/v1/auth/login`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username,
          password,
          totp_code: totpCode || null,
        }),
      })

      if (response.ok) {
        const data = await response.json()
        set({
          isAuthenticated: true,
          user: data.user ?? null,
          permissions: Array.isArray(data.permissions) ? data.permissions : [],
          isLoading: false,
          lastAuthCheck: Date.now(),
          authInitialized: true,
          error: null,
        })
        return true
      }

      const body = await response.json().catch(() => ({}))
      set({
        error: body.detail || 'Usuário ou senha inválidos.',
        isLoading: false,
        isAuthenticated: false,
        user: null,
        permissions: [],
      })
      return false
    } catch {
      set({
        error: 'Não foi possível conectar ao servidor BucketOWS.',
        isLoading: false,
        isAuthenticated: false,
      })
      return false
    }
  },

  logout: async () => {
    try {
      const apiUrl = await getApiUrl()
      const csrf = getCsrfToken()
      const resp = await fetch(`${apiUrl}/api/v1/auth/logout`, {
        method: 'POST',
        credentials: 'include',
        headers: csrf ? { 'X-CSRF-Token': csrf } : {},
      })
      if (!resp.ok && resp.status !== 401) {
        set({
          error: 'Não foi possível encerrar a sessão no servidor. Tente novamente.',
        })
        return false
      }
      set((s) => ({
        authGeneration: s.authGeneration + 1,
        isAuthenticated: false,
        user: null,
        permissions: [],
        lastAuthCheck: null,
        error: null,
        authInitialized: true,
      }))
      if (typeof window !== 'undefined') {
        try {
          if ('BroadcastChannel' in window) {
            const ch = new BroadcastChannel('bucketows-auth')
            ch.postMessage({ type: 'logout', at: Date.now() })
            ch.close()
          }
          window.localStorage?.setItem('bucketows-auth-sync', String(Date.now()))
        } catch {
          // Ignora indisponibilidade de BroadcastChannel/storage
        }
      }
      return true
    } catch {
      set({
        error: 'Erro de comunicação ao encerrar sessão; sua sessão pode continuar ativa.',
      })
      return false
    }
  },

  checkAuth: async () => {
    const state = get()
    if (state.isCheckingAuth) {
      return state.isAuthenticated
    }
    const genAtStart = state.authGeneration
    const now = Date.now()
    if (state.isAuthenticated && state.lastAuthCheck && now - state.lastAuthCheck < 30000) {
      return true
    }

    set({ isCheckingAuth: true })
    try {
      const apiUrl = await getApiUrl()
      const response = await fetch(`${apiUrl}/api/v1/auth/me`, {
        method: 'GET',
        credentials: 'include',
        headers: { 'Cache-Control': 'no-store' },
      })
      if (get().authGeneration !== genAtStart) {
        set({ isCheckingAuth: false })
        return false
      }
      if (response.ok) {
        const data = await response.json()
        if (get().authGeneration !== genAtStart) {
          set({ isCheckingAuth: false })
          return false
        }
        set({
          isAuthenticated: true,
          user: data.user ?? null,
          permissions: Array.isArray(data.permissions) ? data.permissions : [],
          lastAuthCheck: now,
          isCheckingAuth: false,
          authInitialized: true,
        })
        return true
      }
      set({
        isAuthenticated: false,
        user: null,
        permissions: [],
        lastAuthCheck: null,
        isCheckingAuth: false,
        authInitialized: true,
      })
      return false
    } catch {
      set({
        isAuthenticated: false,
        user: null,
        permissions: [],
        lastAuthCheck: null,
        isCheckingAuth: false,
        authInitialized: true,
      })
      return false
    }
  },
}))

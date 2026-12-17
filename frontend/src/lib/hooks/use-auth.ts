'use client'

import { useAuthStore } from '@/lib/stores/auth-store'
import { isSafeInternalRedirect } from '@/lib/navigation/registry'
import { useRouter } from 'next/navigation'
import { useEffect } from 'react'

export function useAuth() {
  const router = useRouter()
  const {
    isAuthenticated,
    user,
    permissions,
    isLoading,
    isCheckingAuth,
    authInitialized,
    login,
    bootstrapSuperadmin,
    logout,
    checkAuth,
    checkAuthRequired,
    bootstrapRequired,
    bootstrapTokenRequired,
    error,
    hasHydrated,
    authRequired,
  } = useAuthStore()

  useEffect(() => {
    if (hasHydrated) {
      if (authRequired === null) {
        checkAuthRequired().then((required) => {
          if (required) {
            void checkAuth()
          }
        })
      } else if (authRequired) {
        void checkAuth()
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hasHydrated, authRequired])

  useEffect(() => {
    if (typeof window === 'undefined') return
    const syncLogout = () => {
      useAuthStore.getState().invalidateAuthGeneration()
      router.push('/login')
    }
    const onStorage = (e: StorageEvent) => {
      if (e.key === 'bucketows-auth-sync') {
        syncLogout()
      }
    }
    window.addEventListener('storage', onStorage)
    let bc: BroadcastChannel | null = null
    if ('BroadcastChannel' in window) {
      bc = new BroadcastChannel('bucketows-auth')
      bc.onmessage = (ev) => {
        if (ev.data?.type === 'logout') {
          syncLogout()
        }
      }
    }
    return () => {
      window.removeEventListener('storage', onStorage)
      bc?.close()
    }
  }, [router])

  const handleLogin = async (username: string, password: string, totpCode?: string) => {
    const success = await login(username, password, totpCode)
    if (success) {
      const redirectPath = sessionStorage.getItem('redirectAfterLogin')
      if (redirectPath && isSafeInternalRedirect(redirectPath)) {
        sessionStorage.removeItem('redirectAfterLogin')
        router.push(redirectPath)
      } else {
        sessionStorage.removeItem('redirectAfterLogin')
        router.push('/dashboard')
      }
    }
    return success
  }

  const handleBootstrap = async (
    username: string,
    fullName: string,
    password: string,
    email?: string,
    bootstrapToken?: string
  ) => {
    const success = await bootstrapSuperadmin(username, fullName, password, email, bootstrapToken)
    if (success) {
      router.push('/dashboard')
    }
    return success
  }

  const handleLogout = async () => {
    const ok = await logout()
    if (ok) {
      router.push('/login')
    }
    return ok
  }

  return {
    isAuthenticated,
    user,
    permissions,
    authRequired,
    isLoading: isLoading || !hasHydrated || isCheckingAuth || !authInitialized,
    error,
    bootstrapRequired,
    bootstrapTokenRequired,
    login: handleLogin,
    bootstrapSuperadmin: handleBootstrap,
    logout: handleLogout,
  }
}

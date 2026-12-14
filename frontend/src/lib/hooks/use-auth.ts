'use client'

import { useAuthStore } from '@/lib/stores/auth-store'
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

  const handleLogin = async (username: string, password: string, totpCode?: string) => {
    const success = await login(username, password, totpCode)
    if (success) {
      const redirectPath = sessionStorage.getItem('redirectAfterLogin')
      if (redirectPath) {
        sessionStorage.removeItem('redirectAfterLogin')
        router.push(redirectPath)
      } else {
        router.push('/library')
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
      router.push('/library')
    }
    return success
  }

  const handleLogout = async () => {
    await logout()
    router.push('/login')
  }

  return {
    isAuthenticated,
    user,
    permissions,
    isLoading: isLoading || !hasHydrated || isCheckingAuth || !authInitialized,
    error,
    bootstrapRequired,
    bootstrapTokenRequired,
    login: handleLogin,
    bootstrapSuperadmin: handleBootstrap,
    logout: handleLogout,
  }
}

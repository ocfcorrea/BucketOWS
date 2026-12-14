// Gerenciamento seguro de CSRF no cliente (sessão real reside exclusivamente em cookie HttpOnly).
export function getCsrfToken(): string | null {
  if (typeof document === 'undefined') {
    return null
  }
  const match = document.cookie
    .split('; ')
    .find((row) => row.startsWith('bucketows_csrf='))
  return match ? decodeURIComponent(match.split('=')[1] ?? '') : null
}

// Mantido por compatibilidade de assinatura; nunca lê ou persiste segredos em localStorage.
export function getAuthToken(): string | null {
  return null
}

'use client'

import { useState, useEffect, useMemo } from 'react'
import { useAuth } from '@/lib/hooks/use-auth'
import { useAuthStore } from '@/lib/stores/auth-store'
import { getApiUrl, getConfig } from '@/lib/config'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { AlertCircle, ShieldCheck } from 'lucide-react'
import { LoadingSpinner } from '@/components/common/LoadingSpinner'
import { useTranslation } from '@/lib/hooks/use-translation'
import {
  DEFAULT_AUTH_POLICY,
  validateBootstrapFields,
  type AuthFieldValidation,
  type AuthPolicy,
} from '@/lib/utils/auth-policy'
import { formatApiError } from '@/lib/utils/error-handler'

export function LoginForm() {
  const { t, language } = useTranslation()
  const [username, setUsername] = useState('')
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [bootstrapToken, setBootstrapToken] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [policy, setPolicy] = useState<AuthPolicy>(DEFAULT_AUTH_POLICY)
  const [clientErrors, setClientErrors] = useState<AuthFieldValidation>({})
  const [submitting, setSubmitting] = useState(false)
  const [localError, setLocalError] = useState<string | null>(null)

  const {
    login,
    bootstrapSuperadmin,
    isLoading,
    error,
    bootstrapRequired,
    bootstrapTokenRequired,
  } = useAuth()
  const { authRequired, checkAuthRequired, hasHydrated } = useAuthStore()
  const [isCheckingAuth, setIsCheckingAuth] = useState(true)
  const [configInfo, setConfigInfo] = useState<{ apiUrl: string; version: string; buildTime: string } | null>(null)

  useEffect(() => {
    getConfig()
      .then((cfg) => {
        setConfigInfo({
          apiUrl: cfg.apiUrl,
          version: cfg.version,
          buildTime: cfg.buildTime,
        })
      })
      .catch(() => undefined)
  }, [])

  useEffect(() => {
    if (!hasHydrated) return
    checkAuthRequired()
      .catch(() => undefined)
      .finally(() => setIsCheckingAuth(false))
  }, [hasHydrated, checkAuthRequired])

  useEffect(() => {
    let active = true
    getApiUrl()
      .then((base) => fetch(`${base.replace(/\/+$/, '')}/api/v1/auth/policy`, { cache: 'no-store' }))
      .then(async (resp) => {
        if (!resp.ok) return
        const data = (await resp.json()) as Partial<AuthPolicy>
        if (!active) return
        setPolicy((prev) => ({
          password_min_length:
            typeof data.password_min_length === 'number' ? data.password_min_length : prev.password_min_length,
          password_max_length:
            typeof data.password_max_length === 'number' ? data.password_max_length : prev.password_max_length,
          username_min_length:
            typeof data.username_min_length === 'number' ? data.username_min_length : prev.username_min_length,
          username_max_length:
            typeof data.username_max_length === 'number' ? data.username_max_length : prev.username_max_length,
          full_name_min_length:
            typeof data.full_name_min_length === 'number' ? data.full_name_min_length : prev.full_name_min_length,
          full_name_max_length:
            typeof data.full_name_max_length === 'number' ? data.full_name_max_length : prev.full_name_max_length,
          bootstrap_token_ttl_hours:
            typeof data.bootstrap_token_ttl_hours === 'number'
              ? data.bootstrap_token_ttl_hours
              : prev.bootstrap_token_ttl_hours,
          session_idle_timeout_seconds:
            typeof data.session_idle_timeout_seconds === 'number'
              ? data.session_idle_timeout_seconds
              : prev.session_idle_timeout_seconds,
          legacy_unscoped_routers_enabled: Boolean(data.legacy_unscoped_routers_enabled),
          mfa_totp_enabled: data.mfa_totp_enabled ?? prev.mfa_totp_enabled,
        }))
      })
      .catch(() => undefined)
    return () => {
      active = false
    }
  }, [])

  const safeError = useMemo(() => {
    if (localError) return localError
    if (error) return formatApiError(error)
    return null
  }, [localError, error])

  if (!hasHydrated || isCheckingAuth) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background">
        <LoadingSpinner />
      </div>
    )
  }

  if (authRequired === null) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background p-4">
        <Card className="w-full max-w-md">
          <CardHeader className="text-center">
            <CardTitle>{t('common.connectionError')}</CardTitle>
            <CardDescription>{t('common.unableToConnect')}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-start gap-2 text-destructive text-sm">
              <AlertCircle className="h-4 w-4 mt-0.5 shrink-0" />
              <div className="flex-1">{safeError || t('auth.connectErrorHint')}</div>
            </div>
            {configInfo && (
              <div className="space-y-2 text-xs text-muted-foreground border-t pt-3">
                <div className="font-medium">{t('common.diagnosticInfo')}:</div>
                <div className="space-y-1 font-mono">
                  <div>{t('common.version')}: {configInfo.version}</div>
                  <div>{t('common.built')}: {new Date(configInfo.buildTime).toLocaleString(language === 'pt-BR' ? 'pt-BR' : 'en-US')}</div>
                  <div className="break-all">{t('common.apiUrl')}: {configInfo.apiUrl}</div>
                  <div className="break-all">{t('common.frontendUrl')}: {typeof window !== 'undefined' ? window.location.href : 'N/A'}</div>
                </div>
                <div className="text-xs pt-2">{t('common.checkConsoleLogs')}</div>
              </div>
            )}
            <Button onClick={() => window.location.reload()} className="w-full">
              {t('common.retryConnection')}
            </Button>
          </CardContent>
        </Card>
      </div>
    )
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (submitting || isLoading) return
    setLocalError(null)
    setClientErrors({})

    if (bootstrapRequired) {
      const validation = validateBootstrapFields(
        {
          username,
          fullName,
          email,
          password,
          confirmPassword,
          bootstrapToken,
          bootstrapTokenRequired,
        },
        policy
      )
      if (Object.keys(validation).length > 0) {
        setClientErrors(validation)
        setLocalError('Revise os campos destacados antes de continuar.')
        return
      }
      setSubmitting(true)
      try {
        await bootstrapSuperadmin(username.trim(), fullName.trim(), password, email.trim() || undefined, bootstrapToken.trim() || undefined)
      } finally {
        setSubmitting(false)
      }
    } else {
      if (!username.trim()) {
        setClientErrors({ username: 'Informe o nome de usuário.' })
        return
      }
      if (!password) {
        setClientErrors({ password: 'Informe a senha.' })
        return
      }
      setSubmitting(true)
      try {
        await login(username.trim(), password, totpCode || undefined)
      } finally {
        setSubmitting(false)
      }
    }
  }

  const busy = isLoading || submitting

  return (
    <div className="min-h-screen flex items-center justify-center bg-background p-4">
      <Card className="w-full max-w-md">
        <CardHeader className="text-center space-y-2">
          <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <CardTitle>
            {bootstrapRequired ? 'Inicialização do BucketOWS' : `${t('common.appName')} · ${t('auth.loginTitle')}`}
          </CardTitle>
          <CardDescription>
            {bootstrapRequired
              ? `Crie a conta inicial de Superadministrador (senha com ${policy.password_min_length} a ${policy.password_max_length} caracteres).`
              : t('auth.loginDesc')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4" noValidate>
            <div className="space-y-1">
              <Input
                type="text"
                placeholder="Nome de usuário"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                disabled={busy}
                minLength={bootstrapRequired ? policy.username_min_length : undefined}
                maxLength={policy.username_max_length}
                required
                aria-invalid={Boolean(clientErrors.username)}
              />
              {clientErrors.username && <p className="text-xs text-destructive">{clientErrors.username}</p>}
            </div>

            {bootstrapRequired && (
              <>
                <div className="space-y-1">
                  <Input
                    type="text"
                    placeholder="Nome completo"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    disabled={busy}
                    minLength={policy.full_name_min_length}
                    maxLength={policy.full_name_max_length}
                    required
                    aria-invalid={Boolean(clientErrors.fullName)}
                  />
                  {clientErrors.fullName && <p className="text-xs text-destructive">{clientErrors.fullName}</p>}
                </div>
                <div className="space-y-1">
                  <Input
                    type="email"
                    placeholder="E-mail (opcional)"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    disabled={busy}
                    aria-invalid={Boolean(clientErrors.email)}
                  />
                  {clientErrors.email && <p className="text-xs text-destructive">{clientErrors.email}</p>}
                </div>
                {bootstrapTokenRequired && (
                  <div className="space-y-1">
                    <Input
                      type="password"
                      placeholder="Token de Bootstrap (BOOTSTRAP_TOKEN)"
                      value={bootstrapToken}
                      onChange={(e) => setBootstrapToken(e.target.value)}
                      disabled={busy}
                      required
                      aria-invalid={Boolean(clientErrors.bootstrapToken)}
                    />
                    {clientErrors.bootstrapToken && <p className="text-xs text-destructive">{clientErrors.bootstrapToken}</p>}
                  </div>
                )}
              </>
            )}

            <div className="space-y-1">
              <Input
                type="password"
                placeholder={t('auth.passwordPlaceholder')}
                autoComplete={bootstrapRequired ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={busy}
                required
                aria-invalid={Boolean(clientErrors.password)}
              />
              {clientErrors.password && <p className="text-xs text-destructive">{clientErrors.password}</p>}
              {bootstrapRequired && (
                <p className="text-xs text-muted-foreground">
                  Mínimo de {policy.password_min_length} caracteres. Evite senhas repetitivas ou contendo o usuário.
                </p>
              )}
            </div>

            {bootstrapRequired && (
              <div className="space-y-1">
                <Input
                  type="password"
                  placeholder="Confirme a senha"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  disabled={busy}
                  required
                  aria-invalid={Boolean(clientErrors.confirmPassword)}
                />
                {clientErrors.confirmPassword && (
                  <p className="text-xs text-destructive">{clientErrors.confirmPassword}</p>
                )}
              </div>
            )}

            {!bootstrapRequired && (
              <Input
                type="text"
                inputMode="numeric"
                placeholder="Código MFA / TOTP (se habilitado)"
                autoComplete="one-time-code"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                disabled={busy}
              />
            )}

            {safeError && (
              <div className="flex items-start gap-2 text-destructive text-sm" role="alert" data-testid="login-error">
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <span className="break-words">{safeError}</span>
              </div>
            )}

            <Button type="submit" className="w-full" disabled={busy || !username.trim() || !password}>
              {busy
                ? t('auth.signingIn')
                : bootstrapRequired
                  ? 'Criar Superadministrador'
                  : t('auth.signIn')}
            </Button>

            {configInfo && (
              <div className="text-xs text-center text-muted-foreground pt-2 border-t">
                <div>BucketOWS {t('common.version')} {configInfo.version}</div>
              </div>
            )}
          </form>
        </CardContent>
      </Card>
    </div>
  )
}

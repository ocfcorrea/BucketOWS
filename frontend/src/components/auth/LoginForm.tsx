'use client'

import { useState, useEffect } from 'react'
import { useAuth } from '@/lib/hooks/use-auth'
import { useAuthStore } from '@/lib/stores/auth-store'
import { getConfig } from '@/lib/config'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { AlertCircle, ShieldCheck } from 'lucide-react'
import { LoadingSpinner } from '@/components/common/LoadingSpinner'
import { useTranslation } from '@/lib/hooks/use-translation'

export function LoginForm() {
  const { t, language } = useTranslation()
  const [username, setUsername] = useState('')
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [bootstrapToken, setBootstrapToken] = useState('')
  const [totpCode, setTotpCode] = useState('')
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
              <div className="flex-1">{error || t('auth.connectErrorHint')}</div>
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
    if (bootstrapRequired) {
      await bootstrapSuperadmin(
        username,
        fullName,
        password,
        email,
        bootstrapToken || undefined
      )
    } else {
      await login(username, password, totpCode || undefined)
    }
  }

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
              ? 'Crie a conta inicial de Superadministrador (mínimo de 15 caracteres).'
              : t('auth.loginDesc')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            <Input
              type="text"
              placeholder="Nome de usuário"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={isLoading}
              required
            />

            {bootstrapRequired && (
              <>
                <Input
                  type="text"
                  placeholder="Nome completo"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  disabled={isLoading}
                  required
                />
                <Input
                  type="email"
                  placeholder="E-mail (opcional)"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  disabled={isLoading}
                />
                {bootstrapTokenRequired && (
                  <Input
                    type="password"
                    placeholder="Token de Bootstrap (BOOTSTRAP_TOKEN)"
                    value={bootstrapToken}
                    onChange={(e) => setBootstrapToken(e.target.value)}
                    disabled={isLoading}
                    required
                  />
                )}
              </>
            )}

            <Input
              type="password"
              placeholder={t('auth.passwordPlaceholder')}
              autoComplete={bootstrapRequired ? 'new-password' : 'current-password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={isLoading}
              required
            />

            {!bootstrapRequired && (
              <Input
                type="text"
                inputMode="numeric"
                placeholder="Código MFA / TOTP (se habilitado)"
                autoComplete="one-time-code"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                disabled={isLoading}
              />
            )}

            {error && (
              <div className="flex items-center gap-2 text-destructive text-sm">
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <Button
              type="submit"
              className="w-full"
              disabled={isLoading || !username.trim() || !password}
            >
              {isLoading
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

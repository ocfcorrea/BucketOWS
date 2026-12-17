'use client'

import { useCallback, useEffect, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { useTranslation } from '@/lib/hooks/use-translation'
import { useTheme, type Theme } from '@/lib/stores/theme-store'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'
import { validateNewPassword, DEFAULT_AUTH_POLICY } from '@/lib/utils/auth-policy'

interface SessionItem {
  id: string
  created_at: string
  last_activity_at: string
  expires_at: string
  ip_address?: string | null
  user_agent?: string | null
  current: boolean
}

export default function AccountPage() {
  const { user, permissions } = useAuth()
  const { theme, setTheme } = useTheme()
  const { language, setLanguage, t } = useTranslation()

  const [sessions, setSessions] = useState<SessionItem[]>([])
  const [loadingSessions, setLoadingSessions] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [changingPassword, setChangingPassword] = useState(false)
  const [stepUpPassword, setStepUpPassword] = useState('')
  const [stepUpAt, setStepUpAt] = useState<string | null>(null)

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true)
    setError(null)
    try {
      const resp = await apiClient.get<SessionItem[]>('/v1/auth/sessions')
      setSessions(resp.data)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar sessões.'))
    } finally {
      setLoadingSessions(false)
    }
  }, [])

  useEffect(() => {
    void loadSessions()
  }, [loadSessions])

  const revokeSession = async (session: SessionItem) => {
    setError(null)
    setInfo(null)
    try {
      await apiClient.delete(`/v1/auth/sessions/${encodeURIComponent(session.id)}`)
      setInfo('Sessão revogada.')
      await loadSessions()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao revogar sessão.'))
    }
  }

  const revokeAll = async () => {
    setError(null)
    setInfo(null)
    try {
      const resp = await apiClient.post('/v1/auth/sessions/revoke-all')
      setInfo(`${resp.data?.revoked_count ?? 0} sessão(ões) revogadas. Faça login novamente.`)
      if (typeof window !== 'undefined') window.location.href = '/login'
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao revogar todas as sessões.'))
    }
  }

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (changingPassword) return
    setError(null)
    setInfo(null)
    if (!currentPassword) {
      setError('Informe a senha atual.')
      return
    }
    const policyError = validateNewPassword(newPassword, confirmPassword, user?.username, DEFAULT_AUTH_POLICY)
    if (policyError) {
      setError(policyError)
      return
    }
    setChangingPassword(true)
    try {
      await apiClient.post('/v1/auth/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
      })
      setInfo('Senha alterada. Todas as sessões anteriores foram revogadas; faça login novamente.')
      if (typeof window !== 'undefined') window.location.href = '/login'
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao alterar senha.'))
    } finally {
      setChangingPassword(false)
    }
  }

  const handleStepUp = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setInfo(null)
    try {
      const resp = await apiClient.post('/v1/auth/step-up', { password: stepUpPassword })
      setStepUpPassword('')
      setStepUpAt(resp.data?.verified_at || new Date().toISOString())
      setInfo('Reautenticação step-up confirmada.')
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha na reautenticação step-up.'))
    }
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6 max-w-5xl" data-testid="account-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Minha Conta</h1>
        <p className="text-sm text-muted-foreground">
          Perfil, segurança, sessões e preferências pessoais (não alteram configurações globais).
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert">
          {error}
        </div>
      )}
      {info && (
        <div className="rounded-md border bg-muted/40 p-3 text-sm" role="status">
          {info}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Perfil</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-2 text-sm md:grid-cols-2">
          <div><span className="text-muted-foreground">Nome: </span>{user?.full_name || '—'}</div>
          <div><span className="text-muted-foreground">Usuário: </span>{user?.username || '—'}</div>
          <div><span className="text-muted-foreground">E-mail: </span>{user?.email || '—'}</div>
          <div><span className="text-muted-foreground">ID: </span><code>{user?.id || '—'}</code></div>
          <div className="flex items-center gap-2">
            <span className="text-muted-foreground">MFA/TOTP: </span>
            <Badge variant={user?.mfa_enabled ? 'default' : 'secondary'}>
              {user?.mfa_enabled ? 'habilitado' : 'não habilitado'}
            </Badge>
          </div>
          <div className="text-xs text-muted-foreground md:col-span-2">
            Permissões efetivas: {(permissions || []).slice(0, 20).join(', ') || '—'}
            {(permissions || []).length > 20 ? ` (+${permissions.length - 20})` : ''}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Alterar senha</CardTitle>
          <CardDescription>Mínimo de 15 caracteres. A alteração revoga todas as sessões ativas.</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleChangePassword} className="grid gap-3 md:grid-cols-3" noValidate>
            <Input
              type="password"
              placeholder="Senha atual"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              aria-label="Senha atual"
              required
            />
            <Input
              type="password"
              placeholder="Nova senha"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              aria-label="Nova senha"
              required
            />
            <Input
              type="password"
              placeholder="Confirmar nova senha"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              aria-label="Confirmar nova senha"
              required
            />
            <div className="md:col-span-3">
              <Button type="submit" disabled={changingPassword}>
                {changingPassword ? 'Alterando...' : 'Alterar senha'}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Reautenticação step-up</CardTitle>
          <CardDescription>Exigida por operações administrativas sensíveis.</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleStepUp} className="flex flex-wrap gap-2">
            <Input
              type="password"
              placeholder="Senha atual para confirmar"
              autoComplete="current-password"
              value={stepUpPassword}
              onChange={(e) => setStepUpPassword(e.target.value)}
              aria-label="Senha para step-up"
              className="max-w-xs"
            />
            <Button type="submit" variant="outline">Confirmar</Button>
          </form>
          {stepUpAt && <p className="text-xs text-muted-foreground mt-2">Última confirmação: {stepUpAt}</p>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base">Sessões ativas</CardTitle>
            <CardDescription>{loadingSessions ? 'Carregando...' : `${sessions.length} sessão(ões)`}</CardDescription>
          </div>
          <Button type="button" variant="destructive" size="sm" onClick={() => void revokeAll()}>
            Encerrar todas as sessões
          </Button>
        </CardHeader>
        <CardContent className="space-y-2">
          {sessions.map((s) => (
            <div key={s.id} className="rounded-md border p-3 text-sm flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-medium flex items-center gap-2">
                  {s.id} {s.current && <Badge variant="default">sessão atual</Badge>}
                </div>
                <div className="text-xs text-muted-foreground break-all">
                  IP {s.ip_address || '—'} · último acesso {s.last_activity_at} · expira {s.expires_at}
                </div>
                {s.user_agent && <div className="text-xs text-muted-foreground truncate max-w-xl">{s.user_agent}</div>}
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={s.current}
                onClick={() => void revokeSession(s)}
              >
                Revogar
              </Button>
            </div>
          ))}
          {!loadingSessions && sessions.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhuma sessão ativa.</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Preferências pessoais</CardTitle>
          <CardDescription>Aplicadas somente neste navegador.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-3 text-sm">
          <label className="flex items-center gap-2">
            {t('common.theme')}:
            <select
              className="rounded-md border bg-background px-2 py-1"
              value={theme}
              onChange={(e) => setTheme(e.target.value as Theme)}
              aria-label="Tema"
            >
              <option value="system">{t('common.system')}</option>
              <option value="light">{t('common.light')}</option>
              <option value="dark">{t('common.dark')}</option>
            </select>
          </label>
          <label className="flex items-center gap-2">
            {t('common.language')}:
            <select
              className="rounded-md border bg-background px-2 py-1"
              value={language || 'pt-BR'}
              onChange={(e) => setLanguage(e.target.value)}
              aria-label="Idioma"
            >
              <option value="pt-BR">Português (Brasil)</option>
              <option value="en-US">English (US)</option>
              <option value="es-ES">Español</option>
            </select>
          </label>
        </CardContent>
      </Card>
    </div>
  )
}

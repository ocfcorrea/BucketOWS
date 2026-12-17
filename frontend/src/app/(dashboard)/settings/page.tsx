'use client'

import { useEffect, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface ConfigData {
  version?: string
  dbStatus?: string
  maxUploadMb?: number
  maxUploadBytes?: number
}

interface PolicyData {
  password_min_length?: number
  password_max_length?: number
  bootstrap_token_ttl_hours?: number
  session_idle_timeout_seconds?: number
  legacy_unscoped_routers_enabled?: boolean
  mfa_totp_enabled?: boolean
}

interface HealthData {
  status?: string
  libraries_count?: number
  documents_count?: number
  jobs_pending?: number
  disk_used_percent?: number
  disk_level?: string
}

interface EgressData {
  allow_external_ai?: boolean
  emergency_kill_switch?: boolean
}

/**
 * Configurações centralizadas: exibe valores efetivos informados pelo backend
 * e classifica cada uma (Tipo A dinâmica / Tipo B implantação / Tipo C protegida).
 * Não edita .env, Compose ou Coolify diretamente pela aplicação.
 */
export default function SettingsPage() {
  const { permissions } = useAuth()
  const [config, setConfig] = useState<ConfigData | null>(null)
  const [policy, setPolicy] = useState<PolicyData | null>(null)
  const [health, setHealth] = useState<HealthData | null>(null)
  const [egress, setEgress] = useState<EgressData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const canReadHealth = permissions.length === 0 || permissions.includes('system.health.read')
  const canReadSecurity = permissions.length === 0 || permissions.includes('system.settings.read') || permissions.includes('system.security.read')

  const load = async () => {
    setLoading(true)
    setError(null)
    const results = await Promise.allSettled([
      apiClient.get<ConfigData>('/config'),
      apiClient.get<PolicyData>('/v1/auth/policy'),
      canReadHealth ? apiClient.get<HealthData>('/v1/admin/system/health') : Promise.resolve({ data: null }),
      canReadSecurity ? apiClient.get<EgressData>('/v1/admin/egress') : Promise.resolve({ data: null }),
    ])
    if (results[0].status === 'fulfilled') setConfig(results[0].value.data)
    if (results[1].status === 'fulfilled') setPolicy(results[1].value.data)
    if (results[2].status === 'fulfilled') setHealth(results[2].value.data)
    if (results[3].status === 'fulfilled') setEgress(results[3].value.data)
    const firstError = results.find((r) => r.status === 'rejected')
    if (firstError && firstError.status === 'rejected') {
      setError(getApiErrorMessage(firstError.reason, (k) => k, 'Falha ao carregar configurações.'))
    }
    setLoading(false)
  }

  useEffect(() => {
    void load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6 max-w-5xl" data-testid="settings-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Configurações do Sistema</h1>
          <p className="text-sm text-muted-foreground">
            Valores efetivos de implantação e política. Alterações de ambiente são feitas em Compose/Coolify com redeploy controlado.
          </p>
        </div>
        <Button type="button" size="sm" variant="outline" onClick={() => void load()}>
          Atualizar
        </Button>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert">
          {error}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Geral e implantação</CardTitle>
          <CardDescription>Tipo B — implantação (somente leitura nesta tela)</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-2 text-sm md:grid-cols-2">
          <div>Versão da API: <strong>{config?.version || '—'}</strong></div>
          <div>Banco de dados: <Badge variant={config?.dbStatus === 'online' ? 'default' : 'secondary'}>{config?.dbStatus || '—'}</Badge></div>
          <div>Status do sistema: <strong>{health?.status || '—'}</strong></div>
          <div>Legacy unscoped routers: <Badge variant={policy?.legacy_unscoped_routers_enabled ? 'destructive' : 'secondary'}>{policy ? (policy.legacy_unscoped_routers_enabled ? 'ativos' : 'desabilitados') : '—'}</Badge></div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Upload e armazenamento</CardTitle>
          <CardDescription>Tipo B — implantação (MAX_UPLOAD_SIZE_MB e derivados)</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-2 text-sm md:grid-cols-2">
          <div>Limite por arquivo: <strong>{config?.maxUploadMb != null ? `${config.maxUploadMb} MiB` : '—'}</strong></div>
          <div>Limite em bytes: <strong>{config?.maxUploadBytes ?? '—'}</strong></div>
          <div>Disco usado: <strong>{health?.disk_used_percent != null ? `${health.disk_used_percent}% (${health.disk_level})` : '—'}</strong></div>
          <div>Quarentena: <Badge variant="default">ClamAV obrigatório em produção</Badge></div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Autenticação e sessões</CardTitle>
          <CardDescription>Política efetiva (Tipo A dinâmica via backend)</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-2 text-sm md:grid-cols-2">
          <div>Senha mínima: <strong>{policy?.password_min_length ?? '—'}</strong></div>
          <div>Senha máxima: <strong>{policy?.password_max_length ?? '—'}</strong></div>
          <div>Tamanho do bootstrap token (horas): <strong>{policy?.bootstrap_token_ttl_hours ?? '—'}</strong></div>
          <div>Idle timeout de sessão (s): <strong>{policy?.session_idle_timeout_seconds ?? '—'}</strong></div>
          <div>MFA TOTP: <Badge variant={policy?.mfa_totp_enabled ? 'default' : 'secondary'}>{policy?.mfa_totp_enabled ? 'habilitado' : 'desabilitado'}</Badge></div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Comunicação externa e segurança</CardTitle>
          <CardDescription>Tipo A — alterável em /admin/egress por administradores autorizados</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-2 text-sm md:grid-cols-2">
          <div>IA externa: <Badge variant={egress?.allow_external_ai ? 'destructive' : 'secondary'}>{egress ? (egress.allow_external_ai ? 'habilitada' : 'bloqueada') : '—'}</Badge></div>
          <div>Kill switch externo: <Badge variant={egress?.emergency_kill_switch ? 'destructive' : 'secondary'}>{egress?.emergency_kill_switch ? 'ativo' : 'inativo'}</Badge></div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Protegidas (Tipo C)</CardTitle>
          <CardDescription>Segredos, chaves, STORAGE_HOST_ROOT e identidade do armazenamento nunca são exibidos integralmente aqui.</CardDescription>
        </CardHeader>
        <CardContent className="text-sm text-muted-foreground">
          Gerencie segredos exclusivamente por Compose/Coolify e pelo assistente oficial (`scripts/setup/cli.py`), com `is_shown_once`.
          {loading && ' Carregando...'}
        </CardContent>
      </Card>
    </div>
  )
}

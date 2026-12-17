'use client'

import { useEffect, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface EgressConfig {
  allow_external_ai?: boolean
  emergency_kill_switch?: boolean
  authorized_providers?: string[]
  authorized_models?: string[]
  authorized_user_ids?: string[]
  authorized_library_ids?: string[]
  allowed_classifications?: string[]
  require_explicit_approval?: boolean
  dlp_mode?: string
}

export default function AdminEgressPage() {
  const { permissions } = useAuth()
  const [config, setConfig] = useState<EgressConfig | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const canRead = permissions.length === 0 || permissions.includes('system.security.read')
  const canUpdate = permissions.length === 0 || permissions.includes('system.security.update')

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const resp = await apiClient.get<EgressConfig>('/v1/admin/egress')
      setConfig(resp.data)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar política de egress.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (canRead) void load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canRead])

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para ler políticas de comunicação externa.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  const updateField = <K extends keyof EgressConfig>(key: K, value: EgressConfig[K]) => {
    setConfig((prev) => (prev ? { ...prev, [key]: value } : prev))
  }

  const save = async () => {
    if (!config) return
    setSaving(true)
    setError(null)
    setInfo(null)
    try {
      const resp = await apiClient.put<EgressConfig>('/v1/admin/egress', {
        allow_external_ai: config.allow_external_ai,
        emergency_kill_switch: config.emergency_kill_switch,
        require_explicit_approval: config.require_explicit_approval,
        dlp_mode: config.dlp_mode,
        authorized_providers: config.authorized_providers || [],
        authorized_models: config.authorized_models || [],
        authorized_user_ids: config.authorized_user_ids || [],
        authorized_library_ids: config.authorized_library_ids || [],
        allowed_classifications: config.allowed_classifications || [],
      })
      setConfig(resp.data)
      setInfo('Política de comunicação externa atualizada.')
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao salvar política de egress.'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-egress-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Comunicação Externa</h1>
        <p className="text-sm text-muted-foreground">
          Controle de egress, gateway, anti-SSRF, DLP e IA externa (bloqueada por padrão).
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

      {loading && <p className="text-sm text-muted-foreground">Carregando política...</p>}

      {config && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              Política efetiva
              <Badge variant={config.allow_external_ai ? 'destructive' : 'secondary'}>
                {config.allow_external_ai ? 'IA externa habilitada' : 'IA externa bloqueada'}
              </Badge>
              {config.emergency_kill_switch && <Badge variant="destructive">kill switch ativo</Badge>}
            </CardTitle>
            <CardDescription>
              Alterações são auditadas. Conteúdo classificado como RESTRICTED nunca sai sem autorização explícita.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={Boolean(config.allow_external_ai)}
                disabled={!canUpdate}
                onChange={(e) => updateField('allow_external_ai', e.target.checked)}
              />
              Permitir provedores externos autorizados (mantém bloqueado por padrão)
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={Boolean(config.require_explicit_approval)}
                disabled={!canUpdate}
                onChange={(e) => updateField('require_explicit_approval', e.target.checked)}
              />
              Exigir aprovação explícita do usuário por transferência
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={Boolean(config.emergency_kill_switch)}
                disabled={!canUpdate}
                onChange={(e) => updateField('emergency_kill_switch', e.target.checked)}
              />
              Controle emergencial (bloqueia toda saída externa)
            </label>
            <div className="grid gap-2 md:grid-cols-2">
              <label className="space-y-1">
                <span className="text-xs text-muted-foreground">Modo DLP</span>
                <select
                  className="w-full rounded-md border bg-background px-2 py-2"
                  value={config.dlp_mode || 'block'}
                  disabled={!canUpdate}
                  onChange={(e) => updateField('dlp_mode', e.target.value)}
                >
                  <option value="block">block</option>
                  <option value="alert">alert</option>
                  <option value="require_approval">require_approval</option>
                  <option value="mask">mask</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-xs text-muted-foreground">Classificações autorizadas (separadas por vírgula)</span>
                <input
                  className="w-full rounded-md border bg-background px-2 py-2"
                  value={(config.allowed_classifications || []).join(',')}
                  disabled={!canUpdate}
                  onChange={(e) =>
                    updateField(
                      'allowed_classifications',
                      e.target.value.split(',').map((v) => v.trim()).filter(Boolean),
                    )
                  }
                />
              </label>
            </div>
            {canUpdate && (
              <Button type="button" onClick={() => void save()} disabled={saving}>
                {saving ? 'Salvando...' : 'Salvar política'}
              </Button>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  )
}

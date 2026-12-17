'use client'

import { useCallback, useEffect, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface HealthData {
  status?: string
  libraries_count?: number
  documents_count?: number
  jobs_pending?: number
  gpu_active_task?: string | null
  disk_used_percent?: number
  disk_level?: string
}

interface SecurityCenterData {
  audit_chain_valid?: boolean
  quarantined_documents?: number
  active_sessions_count?: number
  active_users_count?: number
  disk?: { used_percent?: number; level?: string; free_bytes?: number }
  last_tested_restore_at?: string | null
}

export default function AdminHealthPage() {
  const { permissions } = useAuth()
  const [health, setHealth] = useState<HealthData | null>(null)
  const [security, setSecurity] = useState<SecurityCenterData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const canRead = permissions.length === 0 || permissions.includes('system.health.read')
  const canReadSecurity = permissions.length === 0 || permissions.includes('system.security.read')

  const load = useCallback(async () => {
    setError(null)
    try {
      const resp = await apiClient.get<HealthData>('/v1/admin/system/health')
      setHealth(resp.data)
      if (canReadSecurity) {
        try {
          const sec = await apiClient.get<SecurityCenterData>('/v1/admin/security-center')
          setSecurity(sec.data)
        } catch {
          setSecurity(null)
        }
      }
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao consultar saúde do sistema.'))
    } finally {
      setLoading(false)
    }
  }, [canReadSecurity])

  useEffect(() => {
    if (!canRead) return
    void load()
    const timer = setInterval(() => void load(), 15_000)
    return () => clearInterval(timer)
  }, [canRead, load])

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para consultar saúde do sistema.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-health-page">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Saúde dos Serviços</h1>
          <p className="text-sm text-muted-foreground">
            Indicadores fornecidos pela API e armazenamento; não substitui healthcheck completo da stack.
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

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>API / Sistema</CardDescription>
            <CardTitle className="text-xl flex items-center gap-2">
              <Badge variant={health?.status === 'healthy' ? 'default' : 'secondary'}>
                {loading ? '...' : health?.status || 'desconhecido'}
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="text-sm space-y-1">
            <div>Bibliotecas: <strong>{health?.libraries_count ?? '—'}</strong></div>
            <div>Documentos: <strong>{health?.documents_count ?? '—'}</strong></div>
            <div>Jobs pendentes: <strong>{health?.jobs_pending ?? '—'}</strong></div>
            <div>Tarefa GPU ativa: <strong>{health?.gpu_active_task || 'nenhuma'}</strong></div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Armazenamento</CardDescription>
            <CardTitle className="text-xl">{health?.disk_used_percent != null ? `${health.disk_used_percent}%` : '—'}</CardTitle>
          </CardHeader>
          <CardContent className="text-sm space-y-1">
            <div>Nível: <strong>{health?.disk_level || '—'}</strong></div>
            {security?.disk?.free_bytes != null && (
              <div>Livre: <strong>{(security.disk.free_bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB</strong></div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Integridade</CardDescription>
            <CardTitle className="text-xl">
              <Badge variant={security?.audit_chain_valid ? 'default' : 'secondary'}>
                {security?.audit_chain_valid == null ? '—' : security.audit_chain_valid ? 'Auditoria íntegra' : 'Auditoria violada'}
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="text-sm space-y-1">
            <div>Usuários ativos: <strong>{security?.active_users_count ?? '—'}</strong></div>
            <div>Sessões ativas: <strong>{security?.active_sessions_count ?? '—'}</strong></div>
            <div>Quarentena: <strong>{security?.quarantined_documents ?? '—'}</strong></div>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}

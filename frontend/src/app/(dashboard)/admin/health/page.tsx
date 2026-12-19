'use client'

import { useCallback, useEffect, useRef, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'
import {
  auditIntegrityBadgeVariant,
  auditIntegrityLabel,
  resolveAuditIntegrityState,
} from '@/lib/audit-integrity'

interface HealthComponent {
  status: 'available' | 'degraded' | 'unavailable' | 'disabled' | 'unknown'
  source?: string
  detail?: string
  checked_at?: string
  latency_ms?: number | null
}

interface HealthData {
  status?: string
  checked_at?: string
  components?: Record<string, HealthComponent>
  libraries_count?: number
  documents_count?: number
  jobs_pending?: number
  jobs_running?: number
  jobs_by_status?: Record<string, number>
  gpu_active_task?: string | null
  gpu_coordinator_note?: string
  disk_used_percent?: number | null
  disk_level?: string | null
  disk_area?: string | null
  disk_path?: string | null
  disk_free_bytes?: number | null
  disk_total_bytes?: number | null
  disk_used_bytes?: number | null
  disk_measured_at?: string | null
  disk_available?: boolean | null
  ready?: boolean
  maintenance_state?: string
  migration_state?: string
  readiness?: {
    ready?: boolean
    status?: string
    maintenance_state?: string
    migration_state?: string
    reason_code?: string | null
    reason?: string | null
    outbox_available?: boolean
  } | null
}

interface SecurityCenterData {
  audit_chain_valid?: boolean
  audit_chain_status?: string
  audit_integrity_state?: string
  audit_integrity?: { state?: string; last_manual_verification?: { checked_at?: string } | null } | null
  audit_outbox?: { available?: boolean; pending_count?: number | null; error?: string | null } | null
  quarantined_documents?: number
  active_sessions_count?: number
  active_users_count?: number
  last_tested_restore_at?: string | null
}

const COMPONENT_LABELS: Array<{ key: string; label: string }> = [
  { key: 'api', label: 'API' },
  { key: 'database', label: 'SurrealDB' },
  { key: 'ollama', label: 'Ollama' },
  { key: 'clamav', label: 'ClamAV' },
  { key: 'worker', label: 'Worker' },
  { key: 'transcriber', label: 'Transcriber' },
  { key: 'storage', label: 'Armazenamento' },
  { key: 'egress', label: 'Egress Gateway' },
  { key: 'backup', label: 'Backup' },
  { key: 'frontend', label: 'Frontend' },
]

const STATUS_LABEL: Record<string, string> = {
  available: 'Disponível',
  degraded: 'Degradado',
  unavailable: 'Indisponível',
  disabled: 'Desabilitado',
  unknown: 'Desconhecido',
}

function statusVariant(status?: string): 'default' | 'secondary' | 'destructive' | 'outline' {
  if (status === 'available') return 'default'
  if (status === 'degraded') return 'outline'
  if (status === 'unavailable') return 'destructive'
  return 'secondary'
}

function formatGiB(bytes?: number | null): string {
  if (bytes == null) return '—'
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`
}

export default function AdminHealthPage() {
  const { permissions } = useAuth()
  const [health, setHealth] = useState<HealthData | null>(null)
  const [security, setSecurity] = useState<SecurityCenterData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const canRead = permissions.includes('system.health.read')
  const canReadSecurity = permissions.includes('system.security.read')

  const requestGenRef = useRef(0)
  const load = useCallback(async () => {
    const gen = ++requestGenRef.current
    setError(null)
    try {
      const resp = await apiClient.get<HealthData>('/v1/admin/system/health')
      if (gen !== requestGenRef.current) return
      setHealth(resp.data)
      if (canReadSecurity) {
        try {
          const sec = await apiClient.get<SecurityCenterData>('/v1/admin/security-center')
          if (gen !== requestGenRef.current) return
          setSecurity(sec.data)
        } catch {
          if (gen === requestGenRef.current) setSecurity(null)
        }
      }
    } catch (err) {
      if (gen !== requestGenRef.current) return
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao consultar saúde do sistema.'))
    } finally {
      if (gen === requestGenRef.current) setLoading(false)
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

  const components = health?.components || {}

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-health-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Saúde dos Serviços</h1>
          <p className="text-sm text-muted-foreground">
            Sondas reais com timeout curto (SurrealDB, Ollama, ClamAV, egress, storage, backup e heartbeats de fila).
            Não substitui healthcheck de rede/TLS da implantação.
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
        <CardHeader className="pb-2">
          <CardDescription>Estado agregado</CardDescription>
          <CardTitle className="text-xl flex flex-wrap items-center gap-2">
            <Badge variant={statusVariant(health?.status)} data-testid="health-aggregate">
              {loading ? '...' : STATUS_LABEL[health?.status || ''] || health?.status || 'Desconhecido'}
            </Badge>
            <Badge
              variant={
                (health?.readiness?.ready ?? health?.ready) === true
                  ? 'default'
                  : (health?.readiness?.ready ?? health?.ready) === false
                    ? 'destructive'
                    : 'secondary'
              }
              data-testid="health-readiness"
            >
              {(health?.readiness?.ready ?? health?.ready) === true
                ? 'Prontidão: pronta'
                : (health?.readiness?.ready ?? health?.ready) === false
                  ? 'Prontidão: não pronta'
                  : 'Prontidão: indeterminada'}
            </Badge>
            <span className="text-xs font-normal text-muted-foreground">
              Última verificação: {health?.checked_at || '—'}
            </span>
          </CardTitle>
        </CardHeader>
        {(health?.readiness?.ready ?? health?.ready) === false && (
          <CardContent className="pt-0 text-xs text-destructive" role="alert">
            {(health?.readiness?.maintenance_state ?? health?.maintenance_state)
              ? `Estado operacional: ${health?.readiness?.maintenance_state ?? health?.maintenance_state}${health?.readiness?.migration_state && health.readiness.migration_state !== 'idle' ? ` · migração: ${health.readiness.migration_state}` : ''}. `
              : ''}
            {health?.readiness?.reason || 'Readiness indisponível; indicadores de saúde não comprovam prontidão.'}
          </CardContent>
        )}
      </Card>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {COMPONENT_LABELS.map(({ key, label }) => {
          const comp = components[key]
          return (
            <Card key={key} data-testid={`health-component-${key}`}>
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between gap-2">
                  <CardDescription>{label}</CardDescription>
                  <Badge variant={statusVariant(comp?.status)}>
                    {STATUS_LABEL[comp?.status || ''] || comp?.status || 'Desconhecido'}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="text-xs space-y-1">
                <div className="text-muted-foreground break-words">{comp?.detail || '—'}</div>
                <div className="text-muted-foreground">
                  Origem: {comp?.source || '—'}
                  {comp?.latency_ms != null ? ` · ${comp.latency_ms} ms` : ''}
                </div>
              </CardContent>
            </Card>
          )
        })}
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>API / Sistema</CardDescription>
          </CardHeader>
          <CardContent className="text-sm space-y-1">
            <div>Bibliotecas: <strong>{health?.libraries_count ?? '—'}</strong></div>
            <div>Documentos: <strong>{health?.documents_count ?? '—'}</strong></div>
            <div>Jobs pendentes: <strong>{health?.jobs_pending ?? '—'}</strong></div>
            <div>Jobs em execução: <strong>{health?.jobs_running ?? '—'}</strong></div>
            <div className="text-xs text-muted-foreground">
              Tarefa no coordenador de GPU: {health?.gpu_active_task || 'nenhuma'} — {health?.gpu_coordinator_note || ''}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>
              Armazenamento {health?.disk_area ? `(${health.disk_area})` : ''}
            </CardDescription>
            <CardTitle className="text-xl">
              {health?.disk_available === false
                ? 'Indisponível'
                : health?.disk_used_percent != null
                  ? `${health.disk_used_percent}%`
                  : '—'}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-sm space-y-1">
            <div>Nível: <strong>{health?.disk_available === false ? 'Indisponível' : health?.disk_level || '—'}</strong></div>
            <div>Livre: <strong>{health?.disk_available === false ? 'Indisponível' : formatGiB(health?.disk_free_bytes)}</strong></div>
            <div>Total: <strong>{health?.disk_available === false ? 'Indisponível' : formatGiB(health?.disk_total_bytes)}</strong></div>
            <div className="text-xs text-muted-foreground break-all">
              Caminho real: {health?.disk_path || '—'} · medido em {health?.disk_measured_at || '—'}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Integridade</CardDescription>
            <CardTitle className="text-xl">
              <Badge
                variant={auditIntegrityBadgeVariant(
                  resolveAuditIntegrityState(
                    security?.audit_integrity_state ?? security?.audit_chain_status ?? security?.audit_integrity?.state,
                    security?.audit_chain_valid,
                  ),
                )}
              >
                {security
                  ? auditIntegrityLabel(
                      resolveAuditIntegrityState(
                        security.audit_integrity_state ?? security.audit_chain_status ?? security.audit_integrity?.state,
                        security.audit_chain_valid,
                      ),
                      { prefix: 'Auditoria' },
                    )
                  : '—'}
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

'use client'

import { useEffect, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface BackupManifest {
  id?: string
  timestamp_utc?: string
  consistent?: boolean
  quiesce_coordinated?: boolean
  restic_snapshot_confirmed?: boolean
  integrity_verified?: boolean
  schema_version?: number
}

interface OperationalHealth {
  backup_stale?: boolean
  confirmed_snapshot_count?: number
  unverified_legacy_count?: number
  unquiesced_manifest_count?: number
  repository_available?: boolean | null
  latest_attempt_failed?: boolean
  latest_backup_at?: string | null
  latest_integrity_verified_at?: string | null
  backup_enabled?: boolean
}

interface BackupStatus {
  manifests?: BackupManifest[]
  restores?: Array<Record<string, unknown>>
  backup_quiesce_active?: boolean
  operational_health?: OperationalHealth
  last_tested_restore_at?: string | null
}

export default function AdminBackupPage() {
  const { permissions } = useAuth()
  const [status, setStatus] = useState<BackupStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const canRead = permissions.includes('backup.read')

  useEffect(() => {
    if (!canRead) return
    let active = true
    apiClient
      .get<BackupStatus>('/v1/admin/backup/status')
      .then((resp) => {
        if (active) setStatus(resp.data)
      })
      .catch((err) => {
        if (active) setError(getApiErrorMessage(err, (k) => k, 'Falha ao consultar backup.'))
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [canRead])

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para consultar backup.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  const manifests = [...(status?.manifests || [])].sort((a, b) =>
    String(b.timestamp_utc || '').localeCompare(String(a.timestamp_utc || '')),
  )
  const latest = manifests[0]
  const health: OperationalHealth = status?.operational_health || {}
  const latestJointConsistent =
    !!latest &&
    latest.consistent === true &&
    latest.quiesce_coordinated === true &&
    latest.restic_snapshot_confirmed === true
  const healthUnhealthy =
    health.repository_available === false ||
    health.backup_stale === true ||
    health.latest_attempt_failed === true ||
    (health.unquiesced_manifest_count ?? 0) > 0

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-backup-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Backup e Restauração</h1>
        <p className="text-sm text-muted-foreground">
          Estado real dos manifestos Restic e coordenação de quiesce. A restauração é operação controlada de infraestrutura
          e não é executada por esta tela.
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert">
          {error}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Último manifesto</CardDescription>
            <CardTitle className="text-base">{latest?.timestamp_utc || '—'}</CardTitle>
          </CardHeader>
          <CardContent className="text-sm space-y-1">
            <div>Consistência conjunta: <strong>{latest ? (latestJointConsistent ? 'sim' : 'não confirmada') : '—'}</strong></div>
            <div>Consistente (manifesto): <strong>{latest ? (latest.consistent ? 'sim' : 'não') : '—'}</strong></div>
            <div>Quiesce: <strong>{latest ? (latest.quiesce_coordinated ? 'sim' : 'não') : '—'}</strong></div>
            <div>Snapshot Restic: <strong>{latest ? (latest.restic_snapshot_confirmed ? 'confirmado' : 'não') : '—'}</strong></div>
            {healthUnhealthy && (
              <div className="text-xs text-destructive" role="alert">
                Saúde de backup degradada/indisponível
                {health.repository_available === false ? ' (repositório inacessível)' : ''}
                {health.backup_stale ? ' (vencido)' : ''}
                {(health.unquiesced_manifest_count ?? 0) > 0 ? ` (${health.unquiesced_manifest_count} sem quiesce)` : ''}
              </div>
            )}
            {(health.unverified_legacy_count ?? 0) > 0 && (
              <div className="text-xs text-muted-foreground">
                {health.unverified_legacy_count} manifesto(s) legado(s) sem confirmação Restic
              </div>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Quiesce ativo</CardDescription>
            <CardTitle className="text-base">
              <Badge variant={status?.backup_quiesce_active ? 'destructive' : 'secondary'}>
                {status?.backup_quiesce_active ? 'Sim' : 'Não'}
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="text-sm space-y-1">
            <div>Manifestos: <strong>{manifests.length}</strong></div>
            <div>Restaurações registradas: <strong>{status?.restores?.length ?? 0}</strong></div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Última restauração homologada</CardDescription>
            <CardTitle className="text-base">{status?.last_tested_restore_at || '—'}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {Object.keys(health).length > 0 ? JSON.stringify(health).slice(0, 240) : 'Sem dados de saúde operacional.'}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Manifestos</CardTitle>
          <CardDescription>{loading ? 'Carregando...' : `${manifests.length} manifesto(s)`}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {manifests.slice(0, 30).map((manifest, idx) => (
            <div key={manifest.id || manifest.timestamp_utc || idx} className="rounded-md border p-2 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs">{manifest.timestamp_utc || 'sem timestamp'}</span>
                <div className="flex gap-1.5">
                  <Badge
                    variant={
                      manifest.consistent &&
                      manifest.quiesce_coordinated === true &&
                      manifest.restic_snapshot_confirmed === true
                        ? 'default'
                        : 'destructive'
                    }
                  >
                    {manifest.consistent &&
                    manifest.quiesce_coordinated === true &&
                    manifest.restic_snapshot_confirmed === true
                      ? 'consistente'
                      : 'não consistente'}
                  </Badge>
                  {manifest.integrity_verified && <Badge variant="outline">integridade ok</Badge>}
                </div>
              </div>
            </div>
          ))}
          {!loading && manifests.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhum manifesto de backup registrado.</p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

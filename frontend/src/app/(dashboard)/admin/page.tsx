'use client'

import { useEffect, useState } from 'react'
import Link from 'next/link'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'
import {
  auditIntegrityBadgeVariant,
  auditIntegrityLabel,
  resolveAuditIntegrityState,
} from '@/lib/audit-integrity'
import { Activity, Database, KeyRound, ListChecks, ScrollText, Shield, Users } from 'lucide-react'

interface SecurityCenterData {
  auth_mode?: string
  active_users_count?: number
  active_sessions_count?: number
  quarantined_documents?: number
  audit_chain_valid?: boolean
  audit_chain_status?: string
  audit_integrity_state?: string
  audit_integrity?: { state?: string; last_manual_verification?: { checked_at?: string } | null } | null
  uploads_blocked?: boolean
  maintenance_mode?: boolean
  maintenance_state?: string
  migration_state?: string
  operational_ready?: boolean
  readiness_reason?: string | null
  external_ai_enabled?: boolean
  disk?: { used_percent?: number; level?: string; free_bytes?: number }
}

interface HealthData {
  status?: string
  libraries_count?: number
  documents_count?: number
  jobs_pending?: number
  disk_used_percent?: number
  disk_level?: string
  ready?: boolean
  readiness?: { ready?: boolean; status?: string; maintenance_state?: string }
}

const MAINTENANCE_STATE_LABEL: Record<string, string> = {
  normal: 'Normal',
  draining: 'Drenando',
  maintenance: 'Manutenção',
  migrating: 'Migrando',
  validating: 'Validando',
  recovery_required: 'Recuperação necessária',
  unavailable: 'Indisponível',
  unknown: 'Indeterminado',
}

const LINK_CARDS: Array<{
  href: string
  title: string
  description: string
  icon: typeof Shield
  anyPermissions: string[]
}> = [
  { href: '/admin/users', title: 'Usuários', description: 'Contas, status, papéis e revogação de sessões', icon: Users, anyPermissions: ['users.read'] },
  { href: '/admin/groups', title: 'Grupos', description: 'Grupos e associações de usuários', icon: Users, anyPermissions: ['users.read'] },
  { href: '/admin/roles', title: 'Papéis', description: 'Papéis nativos, personalizados e permissões', icon: Shield, anyPermissions: ['roles.read'] },
  { href: '/admin/security', title: 'Central de Segurança', description: 'Integridade, quarentena, auditoria e controles emergenciais', icon: Shield, anyPermissions: ['system.security.read', 'users.read', 'roles.read', 'audit.read'] },
  { href: '/admin/audit', title: 'Auditoria', description: 'Trilha append-only com verificação de cadeia', icon: ScrollText, anyPermissions: ['audit.read'] },
  { href: '/admin/egress', title: 'Comunicação Externa', description: 'Política de egress, allowlist e DLP', icon: Activity, anyPermissions: ['system.security.read'] },
  { href: '/admin/credentials', title: 'Credenciais de Provedores', description: 'Credenciais criptografadas de provedores de IA', icon: KeyRound, anyPermissions: ['ai.providers.read'] },
  { href: '/admin/service-accounts', title: 'Contas de Serviço', description: 'Tokens programáticos com escopos, validade e revogação', icon: KeyRound, anyPermissions: ['api.tokens.read'] },
  { href: '/admin/jobs', title: 'Fila de Processamento', description: 'Jobs persistidos no SurrealDB com leases/fencing', icon: ListChecks, anyPermissions: ['system.health.read'] },
  { href: '/admin/health', title: 'Saúde dos Serviços', description: 'Estado da API, banco, disco e jobs', icon: Activity, anyPermissions: ['system.health.read'] },
  { href: '/admin/backup', title: 'Backup e Restauração', description: 'Manifestos Restic, quiesce e última restauração', icon: Database, anyPermissions: ['backup.read'] },
]

export default function AdminOverviewPage() {
  const { permissions } = useAuth()
  const [security, setSecurity] = useState<SecurityCenterData | null>(null)
  const [health, setHealth] = useState<HealthData | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  const canReadSecurity =
    permissions.includes('system.security.read') ||
    permissions.includes('users.read') ||
    permissions.includes('roles.read') ||
    permissions.includes('audit.read')
  const canReadHealth = permissions.includes('system.health.read')

  useEffect(() => {
    let active = true
    const load = async () => {
      setLoading(true)
      setError(null)
      const tasks: Array<Promise<void>> = []
      if (canReadSecurity) {
        tasks.push(
          apiClient
            .get<SecurityCenterData>('/v1/admin/security-center')
            .then((r) => {
              if (active) setSecurity(r.data)
            })
            .catch((err) => {
              if (active) setError(getApiErrorMessage(err, (k) => k, 'Acesso negado à central de segurança.'))
            }),
        )
      }
      if (canReadHealth) {
        tasks.push(
          apiClient
            .get<HealthData>('/v1/admin/system/health')
            .then((r) => {
              if (active) setHealth(r.data)
            })
            .catch(() => undefined),
        )
      }
      await Promise.allSettled(tasks)
      if (active) setLoading(false)
    }
    void load()
    return () => {
      active = false
    }
  }, [canReadSecurity, canReadHealth])

  if (!canReadSecurity && !canReadHealth) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissões administrativas.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  const visibleLinks = LINK_CARDS.filter(
    (card) => card.anyPermissions.some((p) => permissions.includes(p)),
  )

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-overview-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Administração</h1>
        <p className="text-sm text-muted-foreground">
          Visão operacional do BucketOWS. Indicadores reais por serviço e sem exposição de segredos.
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive">
          {error}
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Usuários ativos</CardDescription>
            <CardTitle className="text-2xl">{loading ? '—' : security?.active_users_count ?? '—'}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Sessões ativas</CardDescription>
            <CardTitle className="text-2xl">{loading ? '—' : security?.active_sessions_count ?? '—'}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Documentos em quarentena</CardDescription>
            <CardTitle className="text-2xl">{loading ? '—' : security?.quarantined_documents ?? '—'}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Jobs na fila</CardDescription>
            <CardTitle className="text-2xl">{loading ? '—' : health?.jobs_pending ?? '—'}</CardTitle>
          </CardHeader>
        </Card>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Estado de segurança</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            <div className="flex justify-between">
              <span>Cadeia de auditoria</span>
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
                    )
                  : '—'}
              </Badge>
            </div>
            <div className="flex justify-between">
              <span>Uploads</span>
              <Badge variant={security?.uploads_blocked ? 'destructive' : 'secondary'}>
                {security?.uploads_blocked ? 'Suspensos' : security?.uploads_blocked === false ? 'Habilitados' : '—'}
              </Badge>
            </div>
            <div className="flex justify-between">
              <span>Manutenção</span>
              <Badge
                variant={
                  security?.maintenance_state && security.maintenance_state !== 'normal'
                    ? 'destructive'
                    : security?.maintenance_mode
                      ? 'destructive'
                      : 'secondary'
                }
              >
                {security?.maintenance_state
                  ? MAINTENANCE_STATE_LABEL[security.maintenance_state] || security.maintenance_state
                  : security?.maintenance_mode
                    ? 'Ativa'
                    : security?.maintenance_mode === false
                      ? 'Desativada'
                      : '—'}
              </Badge>
            </div>
            <div className="flex justify-between">
              <span>IA externa</span>
              <Badge variant={security?.external_ai_enabled ? 'outline' : 'secondary'}>
                {security?.external_ai_enabled ? 'Habilitada' : 'Bloqueada'}
              </Badge>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Saúde do sistema</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            <div className="flex justify-between">
              <span>Status</span>
              <Badge
                variant={
                  health?.status === 'healthy' || health?.status === 'available'
                    ? 'default'
                    : health?.status === 'unavailable'
                      ? 'destructive'
                      : 'secondary'
                }
              >
                {health?.status || '—'}
              </Badge>
            </div>
            <div className="flex justify-between">
              <span>Prontidão</span>
              <Badge
                variant={
                  (health?.readiness?.ready ?? health?.ready) === true
                    ? 'default'
                    : (health?.readiness?.ready ?? health?.ready) === false
                      ? 'destructive'
                      : 'secondary'
                }
              >
                {(health?.readiness?.ready ?? health?.ready) === true
                  ? 'Pronta'
                  : (health?.readiness?.ready ?? health?.ready) === false
                    ? 'Não pronta'
                    : 'Indeterminada'}
              </Badge>
            </div>
            <div className="flex justify-between"><span>Bibliotecas</span><span>{health?.libraries_count ?? '—'}</span></div>
            <div className="flex justify-between"><span>Documentos</span><span>{health?.documents_count ?? '—'}</span></div>
            <div className="flex justify-between"><span>Disco</span><span>{health?.disk_used_percent != null ? `${health.disk_used_percent}% (${health.disk_level})` : '—'}</span></div>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {visibleLinks.map((card) => (
          <Card key={card.href}>
            <CardHeader>
              <CardTitle className="text-base flex items-center gap-2">
                <card.icon className="h-4 w-4" /> {card.title}
              </CardTitle>
              <CardDescription>{card.description}</CardDescription>
            </CardHeader>
            <CardContent>
              <Button asChild size="sm" variant="outline">
                <Link href={card.href}>Abrir</Link>
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  )
}

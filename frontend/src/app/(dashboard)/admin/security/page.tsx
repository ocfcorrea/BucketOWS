'use client'

import { useCallback, useEffect, useState } from 'react'
import Link from 'next/link'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'
import {
  auditIntegrityBadgeVariant,
  auditIntegrityLabel,
  resolveAuditIntegrityState,
} from '@/lib/audit-integrity'
import { AlertTriangle, ShieldCheck } from 'lucide-react'

interface SecurityCenterData {
  auth_mode: string
  public_registration: boolean
  active_users_count: number
  active_sessions_count: number
  quarantined_documents: number
  external_ai_enabled: boolean
  emergency_kill_switch: boolean
  uploads_blocked: boolean
  maintenance_mode: boolean
  maintenance_state?: string
  migration_state?: string
  operational_ready?: boolean
  mutations_allowed?: boolean
  readiness_reason?: string | null
  audit_chain_valid: boolean
  audit_chain_status?: string
  audit_integrity_state?: string
  audit_integrity?: {
    state?: string
    last_manual_verification?: { checked_at?: string } | null
  } | null
  audit_outbox?: {
    available?: boolean
    pending_count?: number | null
    error?: string | null
  } | null
  disk: { used_percent: number; level: string; free_bytes?: number }
  last_tested_restore_at: string | null
  security_events?: Array<Record<string, unknown>>
}

interface UserItem {
  id: string
  username: string
}

interface LibraryItem {
  id: string
  name: string
}

interface CatalogPermission {
  permission: string
  category: string
  category_label: string
  description: string
}

interface CatalogResponse {
  total: number
  permissions: CatalogPermission[]
  categories: Array<{ key: string; label: string; permissions: CatalogPermission[] }>
}

interface DocumentItem {
  id: string
  title: string
  library_id: string
}

export default function AdminSecurityCenterPage() {
  const { permissions } = useAuth()
  const [data, setData] = useState<SecurityCenterData | null>(null)
  const [users, setUsers] = useState<UserItem[]>([])
  const [libraries, setLibraries] = useState<LibraryItem[]>([])
  const [documents, setDocuments] = useState<DocumentItem[]>([])
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null)
  const [emergencyExecuting, setEmergencyExecuting] = useState(false)
  const [simUser, setSimUser] = useState('')
  const [simPerm, setSimPerm] = useState('documents.read')
  const [simScopeType, setSimScopeType] = useState('system')
  const [simScopeId, setSimScopeId] = useState('system')
  const [simResult, setSimResult] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [emergencyReason, setEmergencyReason] = useState('')
  const [emergencyConfirm, setEmergencyConfirm] = useState(false)

  const canRead = ['system.security.read', 'users.read', 'roles.read', 'audit.read'].some((p) => permissions.includes(p))
  const canSimulate = permissions.includes('users.read')
  const canEmergency = permissions.includes('system.maintenance.execute')
  const canReadSecurityCenter = permissions.includes('system.security.read')

  const loadData = useCallback(async () => {
    try {
      const resp = await apiClient.get<SecurityCenterData>('/v1/admin/security-center')
      setData(resp.data)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Acesso restrito a administradores ou auditores autorizados.'))
    }
  }, [])

  useEffect(() => {
    if (!canRead) return
    if (canReadSecurityCenter) void loadData()
    if (canSimulate) {
      Promise.allSettled([
        apiClient.get<UserItem[]>('/v1/admin/users'),
        apiClient.get<LibraryItem[]>('/v1/libraries'),
        apiClient.get<DocumentItem[]>('/v1/documents'),
        apiClient.get<CatalogResponse>('/v1/admin/permissions/catalog'),
      ]).then(([u, l, d, c]) => {
        if (u.status === 'fulfilled') setUsers(u.value.data)
        if (l.status === 'fulfilled') setLibraries(l.value.data)
        if (d.status === 'fulfilled') setDocuments(d.value.data)
        if (c.status === 'fulfilled') setCatalog(c.value.data)
      })
    }
  }, [canRead, canReadSecurityCenter, canSimulate, loadData])

  const runSimulation = async () => {
    if (!simUser.trim()) return
    setSimResult(null)
    setError(null)
    // Não faz fallback silencioso: escopo específico exige recurso selecionado.
    if (simScopeType !== 'system' && !simScopeId.trim()) {
      setError('Selecione o recurso correspondente ao escopo antes de simular.')
      return
    }
    try {
      const resp = await apiClient.get('/v1/admin/access/simulate', {
        params: {
          user_id: simUser.trim(),
          permission: simPerm.trim(),
          scope_type: simScopeType,
          scope_id: simScopeType === 'system' ? 'system' : simScopeId.trim(),
        },
      })
      setSimResult(
        `${resp.data.allowed ? 'PERMITIDO' : 'NEGADO'} (${resp.data.state}) — ${resp.data.reason}`,
      )
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao simular permissão.'))
    }
  }

  const toggleEmergency = async (field: 'external_ai_kill_switch' | 'uploads_blocked' | 'maintenance_mode', next: boolean) => {
    setError(null)
    setInfo(null)
    if (!emergencyConfirm || !emergencyReason.trim()) {
      setError('Informe o motivo e marque a confirmação explícita de impacto antes de acionar controles emergenciais.')
      return
    }
    setEmergencyExecuting(true)
    try {
      await apiClient.post('/v1/admin/security-center/emergency', {
        [field]: next,
        reason: emergencyReason.trim(),
      })
      setInfo(`Controle emergencial atualizado (${field}=${next}) com registro em auditoria.`)
      setEmergencyReason('')
      setEmergencyConfirm(false)
      await loadData()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao atualizar controle emergencial.'))
    } finally {
      setEmergencyExecuting(false)
    }
  }

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para acessar a Central de Segurança.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-security-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <ShieldCheck className="h-6 w-6" /> Central de Segurança e Governança
          </h1>
          <p className="text-sm text-muted-foreground">
            Monitoramento de autenticação, auditoria encadeada, quarentena, comunicação externa e resposta a emergências.
          </p>
        </div>
        <div className="flex gap-2">
          <Button asChild size="sm" variant="outline">
            <Link href="/admin/audit">Auditoria</Link>
          </Button>
          <Button asChild size="sm" variant="outline">
            <Link href="/admin/jobs">Fila</Link>
          </Button>
          <Button asChild size="sm" variant="outline">
            <Link href="/admin/egress">Egress</Link>
          </Button>
        </div>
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

      {data && (
        <div className="grid gap-4 md:grid-cols-3">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Identidades & Sessões</CardTitle>
            </CardHeader>
            <CardContent className="text-sm space-y-1">
              <div>Modo Auth: <strong>{data.auth_mode}</strong></div>
              <div>Cadastro público: <strong>{data.public_registration ? 'Ativo' : 'Desabilitado'}</strong></div>
              <div>Usuários ativos: <strong>{data.active_users_count}</strong></div>
              <div>Sessões ativas: <strong>{data.active_sessions_count}</strong></div>
              <div>
                Manutenção:{' '}
                <Badge
                  variant={
                    (data.maintenance_state && data.maintenance_state !== 'normal') || data.maintenance_mode
                      ? 'destructive'
                      : 'secondary'
                  }
                >
                  {data.maintenance_state === 'draining'
                    ? 'Drenando'
                    : data.maintenance_state === 'maintenance'
                      ? 'Manutenção'
                      : data.maintenance_state === 'migrating'
                        ? 'Migrando'
                        : data.maintenance_state === 'validating'
                          ? 'Validando'
                          : data.maintenance_state === 'recovery_required'
                            ? 'Recuperação necessária'
                            : data.maintenance_state === 'normal'
                              ? 'Normal'
                              : data.maintenance_mode
                                ? 'Ativa'
                                : 'Desativada'}
                </Badge>
              </div>
              <div>
                Prontidão:{' '}
                <Badge variant={data.operational_ready === true ? 'default' : data.operational_ready === false ? 'destructive' : 'secondary'}>
                  {data.operational_ready === true ? 'Pronta' : data.operational_ready === false ? 'Não pronta' : 'Indeterminada'}
                </Badge>
              </div>
              {data.migration_state && data.migration_state !== 'idle' && (
                <div>Migração: <strong>{data.migration_state}</strong></div>
              )}
              {data.readiness_reason && data.operational_ready === false && (
                <div className="text-xs text-muted-foreground">{data.readiness_reason}</div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Integridade & Comunicação</CardTitle>
            </CardHeader>
            <CardContent className="text-sm space-y-1">
              {(() => {
                const integrityState = resolveAuditIntegrityState(
                  data.audit_integrity_state ?? data.audit_chain_status ?? data.audit_integrity?.state,
                  data.audit_chain_valid,
                )
                const pending = data.audit_outbox?.available
                  ? data.audit_outbox?.pending_count ?? null
                  : null
                return (
                  <>
                    <div>
                      Cadeia de Auditoria:{' '}
                      <Badge variant={auditIntegrityBadgeVariant(integrityState)}>
                        {auditIntegrityLabel(integrityState)}
                      </Badge>
                    </div>
                    {data.audit_integrity?.last_manual_verification?.checked_at && (
                      <div className="text-xs text-muted-foreground">
                        Última verificação manual: {data.audit_integrity.last_manual_verification.checked_at}
                      </div>
                    )}
                    {pending !== null && pending > 0 && (
                      <div className="text-xs text-muted-foreground">
                        {pending} pendência(s) na outbox de auditoria
                      </div>
                    )}
                    {data.audit_outbox?.available === false && (
                      <div className="text-xs text-destructive" role="alert">
                        Outbox indisponível{data.audit_outbox?.error ? `: ${data.audit_outbox.error}` : ''}
                      </div>
                    )}
                  </>
                )
              })()}
              <div>IA Externa: <strong>{data.external_ai_enabled ? 'Habilitada' : 'Bloqueada'}</strong></div>
              <div>Arquivos em Quarentena: <strong>{data.quarantined_documents}</strong></div>
              <div>Disco: <strong>{data.disk.used_percent}% ({data.disk.level})</strong></div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-sm flex items-center gap-1">
                <AlertTriangle className="h-4 w-4" /> Controles de Emergência
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              <Input
                placeholder="Motivo auditável do acionamento"
                value={emergencyReason}
                onChange={(e) => setEmergencyReason(e.target.value)}
                aria-label="Motivo do controle emergencial"
              />
              <label className="flex items-start gap-2 text-xs">
                <input
                  type="checkbox"
                  checked={emergencyConfirm}
                  onChange={(e) => setEmergencyConfirm(e.target.checked)}
                  aria-label="Confirmar impacto"
                />
                Confirmo o impacto imediato desta operação emergencial.
              </label>
              <Button
                size="sm"
                variant={data.emergency_kill_switch ? 'destructive' : 'outline'}
                className="w-full"
                disabled={!canEmergency}
                onClick={() => void toggleEmergency('external_ai_kill_switch', !data.emergency_kill_switch)}
              >
                {data.emergency_kill_switch ? 'Desativar Bloqueio Externo' : 'Bloquear IA Externa Agora'}
              </Button>
              <Button
                size="sm"
                variant={data.uploads_blocked ? 'destructive' : 'outline'}
                className="w-full"
                disabled={!canEmergency}
                onClick={() => void toggleEmergency('uploads_blocked', !data.uploads_blocked)}
              >
                {data.uploads_blocked ? 'Liberar Uploads' : 'Suspender Novos Uploads'}
              </Button>
              <Button
                size="sm"
                variant={data.maintenance_mode ? 'destructive' : 'outline'}
                className="w-full"
                disabled={!canEmergency}
                onClick={() => void toggleEmergency('maintenance_mode', !data.maintenance_mode)}
              >
                {data.maintenance_mode ? 'Sair do Modo Manutenção' : 'Ativar Modo Manutenção'}
              </Button>
            </CardContent>
          </Card>
        </div>
      )}

      {canSimulate && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Simulador de Permissões Efetivas</CardTitle>
            <CardDescription>Inspecione a regra determinante sem impersonar o usuário.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap gap-2">
              <select
                className="rounded-md border bg-background px-2 py-2 text-sm max-w-xs"
                value={simUser}
                onChange={(e) => setSimUser(e.target.value)}
                aria-label="Usuário da simulação"
              >
                <option value="">Selecione usuário</option>
                {users.map((u) => (
                  <option key={u.id} value={u.id}>{u.username} ({u.id})</option>
                ))}
              </select>
              <select
                className="rounded-md border bg-background px-2 py-2 text-sm max-w-xs"
                value={simPerm}
                onChange={(e) => setSimPerm(e.target.value)}
                aria-label="Permissão"
              >
                {(catalog?.categories || []).map((cat) => (
                  <optgroup key={cat.key} label={cat.label}>
                    {cat.permissions.map((perm) => (
                      <option key={perm.permission} value={perm.permission}>
                        {perm.permission} — {perm.description}
                      </option>
                    ))}
                  </optgroup>
                ))}
                {!catalog && <option value={simPerm}>{simPerm}</option>}
              </select>
              <select
                className="rounded-md border bg-background px-2 py-2 text-sm"
                value={simScopeType}
                onChange={(e) => {
                  setSimScopeType(e.target.value)
                  setSimScopeId(e.target.value === 'system' ? 'system' : '')
                }}
                aria-label="Escopo"
              >
                <option value="system">Sistema</option>
                <option value="library">Biblioteca</option>
                <option value="folder">Pasta</option>
                <option value="document">Documento</option>
              </select>
              {simScopeType === 'library' && (
                <select
                  className="rounded-md border bg-background px-2 py-2 text-sm max-w-xs"
                  value={simScopeId}
                  onChange={(e) => setSimScopeId(e.target.value)}
                  aria-label="Biblioteca"
                >
                  <option value="">Selecione biblioteca</option>
                  {libraries.map((l) => (
                    <option key={l.id} value={l.id}>{l.name}</option>
                  ))}
                </select>
              )}
              {simScopeType === 'document' && (
                <select
                  className="rounded-md border bg-background px-2 py-2 text-sm max-w-xs"
                  value={simScopeId}
                  onChange={(e) => setSimScopeId(e.target.value)}
                  aria-label="Documento"
                >
                  <option value="">Selecione documento</option>
                  {documents.map((d) => (
                    <option key={d.id} value={d.id}>{d.title}</option>
                  ))}
                </select>
              )}
              {simScopeType === 'folder' && (
                <Input
                  className="max-w-xs"
                  placeholder="ID da pasta"
                  value={simScopeId}
                  onChange={(e) => setSimScopeId(e.target.value)}
                  aria-label="Pasta"
                />
              )}
              <Button type="button" onClick={() => void runSimulation()} disabled={!simUser || !simPerm}>
                Simular
              </Button>
            </div>
            {simResult && <p className="text-sm font-medium" data-testid="simulation-result">{simResult}</p>}
          </CardContent>
        </Card>
      )}

      {data?.security_events && data.security_events.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Eventos recentes de segurança</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {[...data.security_events].reverse().slice(0, 20).map((evt, idx) => (
              <div key={String(evt.id || idx)} className="rounded border p-2">
                <div className="font-mono">{String(evt.timestamp_utc || '')}</div>
                <div>{String(evt.severity || '')} · {String(evt.category || '')} — {String(evt.message || '')}</div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  )
}

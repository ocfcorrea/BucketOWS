'use client'

import { useCallback, useEffect, useRef, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface AuditEvent {
  id: string
  seq: number
  timestamp_utc: string
  actor_id?: string | null
  actor_username?: string | null
  action: string
  resource_type: string
  resource_id?: string | null
  outcome: 'success' | 'denied' | 'failure'
  reason?: string | null
  source_ip?: string | null
  details?: Record<string, unknown>
}

interface ChainVerification {
  valid: boolean
  checked_at: string
  events_checked: number
  events_total: number
  duration_ms?: number
  scope?: string
  last_seq?: number
  last_event_id?: string | null
  tail_hash?: string
  failure_reason?: string | null
  persisted?: boolean
}

interface OutboxStatusView {
  available?: boolean
  pending_count?: number | null
  failed_pending_count?: number | null
  publication_state?: string
  error?: string | null
  oldest_pending_occurred_at?: string | null
  last_failure?: string | null
}

interface IntegrityView {
  state?: string
  chain_status?: string
  legacy_chain_status?: string
  chain_verification?: ChainVerification | null
  last_manual_verification?: ChainVerification | null
  outbox?: OutboxStatusView
  current_tail?: { last_seq?: number; last_event_id?: string | null; tail_hash?: string }
  limitations?: string
}

interface AuditResponse {
  chain_verification?: ChainVerification | null
  chain_status?: string
  integrity_state?: string
  legacy_chain_status?: string
  integrity?: IntegrityView | null
  outbox?: OutboxStatusView | null
  total: number
  limit: number
  offset: number
  events: AuditEvent[]
}

interface ChainVerifyResponse extends ChainVerification {
  chain_status?: string
  integrity_state?: string
  integrity?: IntegrityView | null
  outbox?: OutboxStatusView | null
}

const PAGE_SIZE = 50

/**
 * Compara horários UTC canônicos preservando microssegundos (Date.parse trunca para ms).
 * Retorna true apenas se `incoming` for estritamente mais recente que `prev`.
 */
export function isNewerChainVerification(
  incoming: ChainVerification | null | undefined,
  prev: ChainVerification | null | undefined,
): boolean {
  if (!incoming) return false
  if (!prev) return true
  const rawIncoming = String(incoming.checked_at || '').trim()
  const rawPrev = String(prev.checked_at || '').trim()
  if (!rawIncoming) return false
  if (!rawPrev) return true
  const canonicalRe = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|\+00:00)$/
  const matchIncoming = rawIncoming.match(canonicalRe)
  const matchPrev = rawPrev.match(canonicalRe)
  if (matchIncoming && matchPrev) {
    const key = (m: RegExpMatchArray) =>
      `${m[1]}.${(m[2] || '').padEnd(6, '0').slice(0, 6)}+00:00`
    return key(matchIncoming) > key(matchPrev)
  }
  const incomingMs = Date.parse(rawIncoming)
  const prevMs = Date.parse(rawPrev)
  if (Number.isNaN(incomingMs)) return false
  if (Number.isNaN(prevMs)) return true
  return incomingMs > prevMs
}

const INTEGRITY_LABELS: Record<string, string> = {
  intact: 'Cadeia íntegra',
  intact_with_pending: 'Íntegra com pendências',
  verification_required: 'Verificação necessária',
  compromised: 'Cadeia comprometida',
  violated: 'Cadeia comprometida',
  unavailable: 'Auditoria indisponível',
  unknown: 'Auditoria indisponível',
  verification: 'Verificação necessária',
}

export default function AdminAuditPage() {
  const { permissions } = useAuth()
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [chainVerification, setChainVerification] = useState<ChainVerification | null>(null)
  const [integrityState, setIntegrityState] = useState<string | null>(null)
  const [outbox, setOutbox] = useState<OutboxStatusView | null>(null)
  const [verifyingChain, setVerifyingChain] = useState(false)
  const latestVerificationRef = useRef<ChainVerification | null>(null)
  const [actionFilter, setActionFilter] = useState('')
  const [outcomeFilter, setOutcomeFilter] = useState('')
  const [userFilter, setUserFilter] = useState('')
  const [resourceType, setResourceType] = useState('')
  const [resourceId, setResourceId] = useState('')
  const [since, setSince] = useState('')
  const [until, setUntil] = useState('')
  const [search, setSearch] = useState('')
  const [order, setOrder] = useState<'desc' | 'asc'>('desc')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [selected, setSelected] = useState<AuditEvent | null>(null)

  const canRead = permissions.includes('audit.read')
  const canExport = permissions.includes('audit.export')

  const buildParams = useCallback(
    (includePaging: boolean) => ({
      action: actionFilter.trim() || undefined,
      actor_username: userFilter.trim() || undefined,
      outcome: outcomeFilter || undefined,
      resource_type: resourceType.trim() || undefined,
      resource_id: resourceId.trim() || undefined,
      since: since.trim() || undefined,
      until: until.trim() || undefined,
      search: search.trim() || undefined,
      order,
      ...(includePaging ? { limit: PAGE_SIZE, offset } : {}),
    }),
    [actionFilter, userFilter, outcomeFilter, resourceType, resourceId, since, until, search, order, offset],
  )

  const requestGenRef = useRef(0)
  const load = useCallback(async () => {
    const gen = ++requestGenRef.current
    setLoading(true)
    setError(null)
    try {
      const resp = await apiClient.get<AuditResponse>('/v1/admin/audit', { params: buildParams(true) })
      if (gen !== requestGenRef.current) return
      setEvents(resp.data.events || [])
      setTotal(resp.data.total || 0)
      // Preserva a verificação manual mais recente mesmo que a listagem responda depois
      // com cache ausente/antigo; comparação textual UTC preserva microssegundos.
      const incomingManual =
        resp.data.chain_verification ??
        resp.data.integrity?.last_manual_verification ??
        resp.data.integrity?.chain_verification ??
        null
      const previousManual = latestVerificationRef.current
      const localManualIsNewer =
        previousManual !== null &&
        (incomingManual === null || isNewerChainVerification(previousManual, incomingManual))
      if (!localManualIsNewer) {
        if (incomingManual && isNewerChainVerification(incomingManual, previousManual)) {
          latestVerificationRef.current = incomingManual
          setChainVerification(incomingManual)
        }
        if (!previousManual && incomingManual) {
          latestVerificationRef.current = incomingManual
          setChainVerification(incomingManual)
        }
        const nextIntegrityState =
          resp.data.integrity_state ??
          resp.data.chain_status ??
          resp.data.integrity?.state ??
          null
        if (nextIntegrityState) setIntegrityState(nextIntegrityState)
        const nextOutbox = resp.data.outbox ?? resp.data.integrity?.outbox ?? null
        setOutbox(nextOutbox)
      }
    } catch (err) {
      if (gen !== requestGenRef.current) return
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar auditoria.'))
    } finally {
      if (gen === requestGenRef.current) setLoading(false)
    }
  }, [buildParams])

  const verifyChain = async () => {
    setVerifyingChain(true)
    setError(null)
    setInfo(null)
    try {
      // Contrato GET/POST: a execução da verificação integral é mutante (persiste evidência)
      // e exige POST com CSRF; GET de /chain-verify apenas consulta a evidência disponível.
      const resp = await apiClient.post<ChainVerifyResponse>('/v1/admin/audit/chain-verify', {})
      const incoming = resp.data
      // Resultado local com evidência NÃO persistida (ex.: fencing perdido/falha de
      // gravação) não pode virar última verificação manual nem sucesso durável.
      if (incoming.persisted === false) {
        const detail = incoming.valid
          ? 'A varredura local terminou sem detectar falha, mas a evidência NÃO foi persistida (persisted=false); o resultado não substitui a última evidência autoritativa.'
          : 'A varredura local detectou possível comprometimento, porém a evidência NÃO foi persistida (persisted=false); reexecute a verificação e investigue a falha de persistência/fencing.'
        setError(detail)
        setInfo(null)
        return
      }
      const previousManual = latestVerificationRef.current
      const accepted = isNewerChainVerification(incoming, previousManual)
      if (accepted) {
        latestVerificationRef.current = incoming
        setChainVerification(incoming)
        const nextState =
          incoming.integrity_state ??
          incoming.chain_status ??
          incoming.integrity?.state ??
          (incoming.valid ? 'intact' : 'compromised')
        setIntegrityState(nextState)
        setOutbox(incoming.outbox ?? incoming.integrity?.outbox ?? null)
      }
      setInfo(
        incoming.valid
          ? `Cadeia íntegra verificada: ${incoming.events_checked} de ${incoming.events_total} evento(s) até a sequência ${incoming.last_seq ?? incoming.events_checked}, em ${incoming.checked_at}.`
          : `Cadeia COMPROMETIDA: falha${incoming.failure_reason ? ` (${incoming.failure_reason})` : ''} detectada após ${incoming.events_checked} evento(s) verificado(s) em ${incoming.checked_at}.`,
      )
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao verificar a cadeia de auditoria.'))
    } finally {
      setVerifyingChain(false)
    }
  }

  useEffect(() => {
    if (canRead) void load()
  }, [canRead, load])

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão de auditoria.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  const downloadBlob = (data: unknown, name: string) => {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    a.click()
    URL.revokeObjectURL(url)
  }

  const exportPage = () => {
    downloadBlob(
      { exported: events.length, page_total: total, events },
      `auditoria-pagina-${offset}-${new Date().toISOString().slice(0, 10)}.json`,
    )
  }

  const exportAll = async () => {
    setError(null)
    setInfo(null)
    try {
      const resp = await apiClient.get('/v1/admin/audit/export', { params: buildParams(false) })
      downloadBlob(resp.data, `auditoria-completa-${new Date().toISOString().slice(0, 10)}.json`)
      const consistency = (resp.data as { consistency?: { complete?: boolean; reason?: string; boundary_seq?: number } }).consistency
      const completeness =
        consistency?.complete === false
          ? ` (incompleta: ${consistency.reason || 'pendências no escopo'}; fronteira seq ${consistency.boundary_seq ?? '—'})`
          : ` (fronteira seq ${consistency?.boundary_seq ?? (resp.data as { boundary_seq?: number }).boundary_seq ?? '—'})`
      setInfo(
        `Exportação integral autorizada: ${resp.data.exported} de ${resp.data.total_matched} evento(s)` +
          (resp.data.truncated ? ' (truncada pelo limite operacional)' : '') +
          completeness +
          '.',
      )
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao exportar auditoria completa.'))
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1
  const applyFilters = () => setOffset(0)
  const effectiveIntegrityState =
    integrityState ??
    (chainVerification
      ? chainVerification.valid
        ? 'intact'
        : 'compromised'
      : 'verification_required')
  const integrityLabel =
    INTEGRITY_LABELS[effectiveIntegrityState] ?? 'Verificação necessária'
  const integrityVariant:
    | 'default'
    | 'secondary'
    | 'destructive'
    | 'outline' =
    effectiveIntegrityState === 'intact'
      ? 'default'
      : effectiveIntegrityState === 'compromised' ||
          effectiveIntegrityState === 'violated'
        ? 'destructive'
        : 'secondary'
  const outboxAvailable = outbox ? outbox.available !== false : null
  const outboxPending =
    outboxAvailable && outbox && typeof outbox.pending_count === 'number'
      ? outbox.pending_count
      : null

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-audit-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Auditoria</h1>
          <p className="text-sm text-muted-foreground">
            Trilha append-only encadeada por SHA-256, com filtros e paginação reais. Eventos não podem ser editados ou excluídos.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge
            data-testid="audit-integrity-badge"
            variant={integrityVariant}
            title={
              chainVerification
                ? `Última verificação manual: ${chainVerification.checked_at} · estado atual: ${effectiveIntegrityState}`
                : `Estado atual: ${effectiveIntegrityState} (nenhuma verificação manual registrada)`
            }
          >
            {integrityLabel}
          </Badge>
          {chainVerification && (
            <span className="text-xs text-muted-foreground" data-testid="audit-last-manual-verification">
              Última verificação manual em {chainVerification.checked_at} ({chainVerification.events_checked}/{chainVerification.events_total})
            </span>
          )}
          {outboxAvailable === false && (
            <span className="text-xs text-destructive" role="alert">
              Outbox indisponível{outbox?.error ? `: ${outbox.error}` : ''}
            </span>
          )}
          {outboxPending !== null && outboxPending > 0 && (
            <span className="text-xs text-muted-foreground" data-testid="audit-outbox-pending">
              {outboxPending} pendência(s) na outbox
            </span>
          )}
          {effectiveIntegrityState === 'verification_required' && (
            <span className="text-xs text-muted-foreground" data-testid="audit-verification-required">
              Evidência não cobre a cauda atual; execute &quot;Verificar cadeia&quot;.
            </span>
          )}
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => void verifyChain()}
            disabled={verifyingChain || !canExport}
            title={!canExport ? 'Requer permissão audit.export para executar e persistir a verificação.' : undefined}
          >
            {verifyingChain ? 'Verificando cadeia...' : 'Verificar cadeia'}
          </Button>
          <Button type="button" size="sm" variant="outline" onClick={exportPage}>
            Exportar página
          </Button>
          {canExport && (
            <Button type="button" size="sm" variant="outline" onClick={() => void exportAll()}>
              Exportar tudo (autorizado)
            </Button>
          )}
        </div>
      </div>

      <Card>
        <CardContent className="pt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <Input placeholder="Ação (ex.: documents.upload)" value={actionFilter} onChange={(e) => setActionFilter(e.target.value)} aria-label="Filtrar ação" />
          <Input placeholder="Usuário" value={userFilter} onChange={(e) => setUserFilter(e.target.value)} aria-label="Filtrar usuário" />
          <Input placeholder="Tipo de recurso" value={resourceType} onChange={(e) => setResourceType(e.target.value)} aria-label="Filtrar tipo de recurso" />
          <Input placeholder="ID do recurso" value={resourceId} onChange={(e) => setResourceId(e.target.value)} aria-label="Filtrar ID do recurso" />
          <Input type="datetime-local" value={since} onChange={(e) => setSince(e.target.value)} aria-label="Desde (UTC)" />
          <Input type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} aria-label="Até (UTC)" />
          <Input placeholder="Busca textual" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Busca textual" />
          <div className="flex gap-2">
            <select
              className="rounded-md border bg-background px-2 py-2 text-sm"
              value={outcomeFilter}
              onChange={(e) => setOutcomeFilter(e.target.value)}
              aria-label="Filtrar resultado"
            >
              <option value="">Todos</option>
              <option value="success">success</option>
              <option value="denied">denied</option>
              <option value="failure">failure</option>
            </select>
            <select
              className="rounded-md border bg-background px-2 py-2 text-sm"
              value={order}
              onChange={(e) => setOrder(e.target.value as 'desc' | 'asc')}
              aria-label="Ordenação"
            >
              <option value="desc">Mais recentes</option>
              <option value="asc">Mais antigos</option>
            </select>
          </div>
          <div className="sm:col-span-2 lg:col-span-4 flex gap-2">
            <Button type="button" size="sm" onClick={applyFilters}>
              Aplicar filtros
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => void load()}>
              Atualizar
            </Button>
          </div>
        </CardContent>
      </Card>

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
          <CardTitle className="text-base">Eventos</CardTitle>
          <CardDescription>
            {loading ? 'Carregando...' : `${events.length} de ${total} evento(s) · página ${currentPage}/${totalPages}`}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {events.map((event) => (
            <button
              key={event.id}
              type="button"
              onClick={() => setSelected(event)}
              className="block w-full rounded-md border p-2 text-left text-sm hover:bg-muted"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs text-muted-foreground">
                  #{event.seq} · {event.timestamp_utc}
                </span>
                <Badge
                  variant={
                    event.outcome === 'success'
                      ? 'default'
                      : event.outcome === 'denied'
                        ? 'destructive'
                        : 'outline'
                  }
                >
                  {event.outcome}
                </Badge>
              </div>
              <div className="font-medium mt-1">{event.action}</div>
              <div className="text-xs text-muted-foreground">
                {event.actor_username || event.actor_id || 'sistema'} → {event.resource_type}
                {event.resource_id ? `:${event.resource_id}` : ''}
              </div>
            </button>
          ))}
          {!loading && events.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhum evento encontrado.</p>
          )}
          <div className="flex items-center justify-between pt-2">
            <Button type="button" size="sm" variant="outline" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
              Anterior
            </Button>
            <span className="text-xs text-muted-foreground">Página {currentPage} de {totalPages}</span>
            <Button type="button" size="sm" variant="outline" disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>
              Próxima
            </Button>
          </div>
        </CardContent>
      </Card>

      {selected && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-base">Detalhes do evento</CardTitle>
            <Button type="button" size="sm" variant="ghost" onClick={() => setSelected(null)}>
              Fechar
            </Button>
          </CardHeader>
          <CardContent>
            <pre className="overflow-auto rounded bg-muted p-3 text-xs">
              {JSON.stringify(selected, null, 2)}
            </pre>
          </CardContent>
        </Card>
      )}
    </div>
  )
}

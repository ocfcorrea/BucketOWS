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
}

interface AuditResponse {
  chain_verification?: ChainVerification | null
  total: number
  limit: number
  offset: number
  events: AuditEvent[]
}

const PAGE_SIZE = 50

export default function AdminAuditPage() {
  const { permissions } = useAuth()
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [chainVerification, setChainVerification] = useState<ChainVerification | null>(null)
  const [verifyingChain, setVerifyingChain] = useState(false)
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
      // A consulta NÃO declara a cadeia íntegra; apenas exibe a última verificação efetiva.
      // Não sobrescreve uma verificação manual mais recente com cache ausente/antigo.
      setChainVerification((prev) => {
        const incoming = resp.data.chain_verification ?? null
        if (!incoming) return prev
        if (!prev) return incoming
        const incomingTime = Date.parse(incoming.checked_at)
        const prevTime = Date.parse(prev.checked_at)
        if (Number.isNaN(incomingTime)) return prev
        if (!Number.isNaN(prevTime) && incomingTime < prevTime) return prev
        return incoming
      })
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
      const resp = await apiClient.get<ChainVerification>('/v1/admin/audit/chain-verify')
      setChainVerification(resp.data)
      setInfo(
        resp.data.valid
          ? `Cadeia íntegra: ${resp.data.events_checked} de ${resp.data.events_total} evento(s) verificados em ${resp.data.checked_at}.`
          : `Cadeia VIOLADA: falha detectada após ${resp.data.events_checked} evento(s) verificado(s) em ${resp.data.checked_at}.`,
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
      setInfo(
        `Exportação integral autorizada: ${resp.data.exported} de ${resp.data.total_matched} evento(s)` +
          (resp.data.truncated ? ' (truncada pelo limite operacional).' : '.'),
      )
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao exportar auditoria completa.'))
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1
  const applyFilters = () => setOffset(0)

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
            variant={
              chainVerification === null
                ? 'secondary'
                : chainVerification.valid
                  ? 'default'
                  : 'destructive'
            }
            title={
              chainVerification
                ? `Última verificação efetiva: ${chainVerification.checked_at}`
                : 'Nenhuma verificação integral da cadeia foi executada ainda'
            }
          >
            {chainVerification === null
              ? 'Cadeia não verificada'
              : chainVerification.valid
                ? 'Cadeia íntegra'
                : 'Cadeia VIOLADA'}
          </Badge>
          {chainVerification && (
            <span className="text-xs text-muted-foreground">
              Verificada em {chainVerification.checked_at} ({chainVerification.events_checked}/{chainVerification.events_total})
            </span>
          )}
          <Button type="button" size="sm" variant="outline" onClick={() => void verifyChain()} disabled={verifyingChain}>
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

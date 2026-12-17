'use client'

import { useEffect, useMemo, useState } from 'react'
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

interface AuditResponse {
  chain_valid: boolean
  events: AuditEvent[]
}

export default function AdminAuditPage() {
  const { permissions } = useAuth()
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [chainValid, setChainValid] = useState<boolean | null>(null)
  const [actionFilter, setActionFilter] = useState('')
  const [outcomeFilter, setOutcomeFilter] = useState('')
  const [userFilter, setUserFilter] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<AuditEvent | null>(null)

  const canRead = permissions.length === 0 || permissions.includes('audit.read')

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const resp = await apiClient.get<AuditResponse>('/v1/admin/audit', {
        params: { action: actionFilter.trim() || undefined, limit: 500 },
      })
      setEvents(resp.data.events || [])
      setChainValid(Boolean(resp.data.chain_valid))
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar auditoria.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (canRead) void load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canRead])

  const filtered = useMemo(() => {
    const u = userFilter.trim().toLowerCase()
    return events.filter((e) => {
      if (outcomeFilter && e.outcome !== outcomeFilter) return false
      if (u) {
        const hay = `${e.actor_username || ''} ${e.actor_id || ''}`.toLowerCase()
        if (!hay.includes(u)) return false
      }
      return true
    })
  }, [events, outcomeFilter, userFilter])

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

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `auditoria-${new Date().toISOString().slice(0, 10)}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-audit-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Auditoria</h1>
          <p className="text-sm text-muted-foreground">
            Trilha append-only encadeada por SHA-256. Eventos não podem ser editados ou excluídos arbitrariamente.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant={chainValid === true ? 'default' : chainValid === false ? 'destructive' : 'secondary'}>
            {chainValid === null ? 'Cadeia —' : chainValid ? 'Cadeia íntegra' : 'Cadeia VIOLADA'}
          </Badge>
          <Button type="button" size="sm" variant="outline" onClick={exportJson}>
            Exportar JSON
          </Button>
        </div>
      </div>

      <Card>
        <CardContent className="pt-4 flex flex-wrap gap-2">
          <Input
            placeholder="Ação (ex.: documents.upload)"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            aria-label="Filtrar ação"
            className="max-w-xs"
          />
          <Input
            placeholder="Usuário"
            value={userFilter}
            onChange={(e) => setUserFilter(e.target.value)}
            aria-label="Filtrar usuário"
            className="max-w-xs"
          />
          <select
            className="rounded-md border bg-background px-2 py-2 text-sm"
            value={outcomeFilter}
            onChange={(e) => setOutcomeFilter(e.target.value)}
            aria-label="Filtrar resultado"
          >
            <option value="">Todos os resultados</option>
            <option value="success">success</option>
            <option value="denied">denied</option>
            <option value="failure">failure</option>
          </select>
          <Button type="button" size="sm" onClick={() => void load()}>
            Aplicar
          </Button>
        </CardContent>
      </Card>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert">
          {error}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Eventos</CardTitle>
          <CardDescription>
            {loading ? 'Carregando...' : `${filtered.length} evento(s) exibido(s)`}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {filtered.map((event) => (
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
          {!loading && filtered.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhum evento encontrado.</p>
          )}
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

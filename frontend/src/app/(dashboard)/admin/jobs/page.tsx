'use client'

import { useCallback, useEffect, useRef, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface ProcessingJobItem {
  id: string
  job_type: string
  document_id: string
  document_version_id?: string | null
  actor_id: string
  priority: number
  status: string
  progress_pct: number
  attempts: number
  max_attempts: number
  worker_id?: string | null
  error_message?: string | null
  operation_revision?: number
  restore_epoch?: number
  pause_reason?: string | null
  created_at?: string
  updated_at?: string
  payload?: Record<string, unknown>
  result?: Record<string, unknown> | null
}

interface JobsResponse {
  items: ProcessingJobItem[]
  total: number
  counts: Record<string, number>
  limit: number
  offset: number
  order: string
}

const STATUS_ORDER = [
  'pending',
  'running',
  'paused',
  'completed',
  'completed_with_warnings',
  'error',
  'cancelled',
  'blocked_by_security',
]

const PAGE_SIZE = 25

export default function AdminJobsPage() {
  const { permissions } = useAuth()
  const [jobs, setJobs] = useState<ProcessingJobItem[]>([])
  const [total, setTotal] = useState(0)
  const [counts, setCounts] = useState<Record<string, number>>({})
  const [statusFilter, setStatusFilter] = useState('')
  const [jobType, setJobType] = useState('')
  const [search, setSearch] = useState('')
  const [offset, setOffset] = useState(0)
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const requestGenRef = useRef(0)

  const canRead = permissions.includes('system.health.read')

  const load = useCallback(async () => {
    const gen = ++requestGenRef.current
    setError(null)
    try {
      const params = {
        status: statusFilter || undefined,
        job_type: jobType.trim() || undefined,
        search: search.trim() || undefined,
        limit: PAGE_SIZE,
        offset,
      }
      let data: JobsResponse | ProcessingJobItem[] | null = null
      try {
        // Contrato novo: endpoint dedicado com totais/contadores
        const resp = await apiClient.get<JobsResponse>('/v1/admin/jobs/page', { params })
        data = resp.data
      } catch (pageErr) {
        const status = (pageErr as { response?: { status?: number } })?.response?.status
        if (status !== 404) throw pageErr
        // Backend anterior (sem /jobs/page): contrato histórico em array
        const legacy = await apiClient.get<ProcessingJobItem[]>('/v1/admin/jobs', { params })
        data = legacy.data
      }
      if (gen !== requestGenRef.current) return
      if (Array.isArray(data)) {
        setJobs(data)
        setTotal(data.length)
        const derived: Record<string, number> = {}
        for (const j of data) derived[j.status] = (derived[j.status] || 0) + 1
        setCounts(derived)
      } else if (data) {
        setJobs(data.items || [])
        setTotal(data.total || 0)
        setCounts(data.counts || {})
      }
    } catch (err) {
      if (gen !== requestGenRef.current) return
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar fila de processamento.'))
    } finally {
      if (gen === requestGenRef.current) setLoading(false)
    }
  }, [statusFilter, jobType, search, offset])

  const selectedJob = selectedJobId ? jobs.find((j) => j.id === selectedJobId) || null : null

  useEffect(() => {
    if (!canRead) return
    void load()
    const timer = setInterval(() => void load(), 10_000)
    return () => clearInterval(timer)
  }, [canRead, load])

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para consultar a fila.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-jobs-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Fila de Processamento</h1>
          <p className="text-sm text-muted-foreground">
            Contadores reais agregados no banco por estado oficial (JobStatus), com filtros, busca e paginação.
          </p>
        </div>
        <Button type="button" size="sm" variant="outline" onClick={() => void load()}>
          Atualizar
        </Button>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-8">
        {STATUS_ORDER.map((st) => (
          <button
            key={st}
            type="button"
            onClick={() => {
              setStatusFilter(statusFilter === st ? '' : st)
              setOffset(0)
            }}
            className={`rounded-md border p-2 text-left text-xs ${
              statusFilter === st ? 'ring-2 ring-primary' : ''
            }`}
            data-testid={`job-count-${st}`}
          >
            <div className="text-muted-foreground truncate">{st}</div>
            <div className="text-base font-semibold">{counts[st] ?? 0}</div>
          </button>
        ))}
      </div>

      <Card>
        <CardContent className="pt-4 flex flex-wrap items-center gap-2">
          <select
            className="rounded-md border bg-background px-2 py-2 text-sm"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value)
              setOffset(0)
            }}
            aria-label="Filtrar status"
          >
            <option value="">Todos os status</option>
            {STATUS_ORDER.map((st) => (
              <option key={st} value={st}>{st}</option>
            ))}
          </select>
          <Input
            className="max-w-[200px]"
            placeholder="Tipo do job"
            value={jobType}
            onChange={(e) => {
              setJobType(e.target.value)
              setOffset(0)
            }}
            aria-label="Filtrar tipo de job"
          />
          <Input
            className="max-w-[260px]"
            placeholder="Buscar por tipo, documento ou worker..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value)
              setOffset(0)
            }}
            aria-label="Buscar jobs"
          />
        </CardContent>
      </Card>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert">
          {error}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Jobs</CardTitle>
          <CardDescription>
            {loading ? 'Carregando...' : `${jobs.length} de ${total} job(s) · página ${currentPage}/${totalPages}`}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {jobs.map((job) => (
            <button
              key={job.id}
              type="button"
              onClick={() => setSelectedJobId(job.id)}
              className="block w-full rounded-md border p-3 text-left text-sm space-y-1 hover:bg-muted"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">{job.job_type}</span>
                <div className="flex gap-1.5">
                  <Badge variant={job.status === 'running' ? 'default' : job.status === 'error' ? 'destructive' : 'secondary'}>
                    {job.status}
                  </Badge>
                  {job.status === 'running' && (
                    <Badge variant="outline">{Math.round(job.progress_pct || 0)}%</Badge>
                  )}
                  {job.pause_reason && (
                    <Badge variant="outline" title={job.pause_reason}>
                      interrompido: {job.pause_reason}
                    </Badge>
                  )}
                </div>
              </div>
              <div className="text-xs text-muted-foreground break-all">
                doc {job.document_id}
              </div>
              <div className="text-xs text-muted-foreground">
                tentativas {job.attempts}/{job.max_attempts} · worker {job.worker_id || '—'} · prioridade {job.priority}
              </div>
              {job.error_message && <div className="text-xs text-destructive">{job.error_message}</div>}
              {(job.operation_revision != null || job.restore_epoch != null) && (
                <div className="text-xs text-muted-foreground">
                  revisão operacional {job.operation_revision ?? '—'} · restore epoch {job.restore_epoch ?? '—'}
                </div>
              )}
            </button>
          ))}
          {!loading && jobs.length === 0 && <p className="text-sm text-muted-foreground">Nenhum job encontrado.</p>}
          <div className="flex items-center justify-between pt-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            >
              Anterior
            </Button>
            <span className="text-xs text-muted-foreground">Página {currentPage} de {totalPages}</span>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset(offset + PAGE_SIZE)}
            >
              Próxima
            </Button>
          </div>
        </CardContent>
      </Card>

      {selectedJob && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-base">Detalhes do job</CardTitle>
            <Button type="button" size="sm" variant="ghost" onClick={() => setSelectedJobId(null)}>Fechar</Button>
          </CardHeader>
          <CardContent>
            <pre className="overflow-auto rounded bg-muted p-3 text-xs">
              {JSON.stringify(selectedJob, null, 2)}
            </pre>
          </CardContent>
        </Card>
      )}
      {selectedJobId && !selectedJob && !loading && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-base">Detalhes do job</CardTitle>
            <Button type="button" size="sm" variant="ghost" onClick={() => setSelectedJobId(null)}>Fechar</Button>
          </CardHeader>
          <CardContent className="text-sm text-muted-foreground">
            O job selecionado não está na página atual (pode ter avançado de estado ou saído do filtro). Atualize a lista ou navegue pelas páginas para localizá-lo.
          </CardContent>
        </Card>
      )}
    </div>
  )
}

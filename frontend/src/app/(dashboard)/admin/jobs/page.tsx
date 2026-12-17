'use client'

import { useCallback, useEffect, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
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
  created_at?: string
  updated_at?: string
  payload?: Record<string, unknown>
}

export default function AdminJobsPage() {
  const { permissions } = useAuth()
  const [jobs, setJobs] = useState<ProcessingJobItem[]>([])
  const [statusFilter, setStatusFilter] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const canRead = permissions.length === 0 || permissions.includes('system.health.read')

  const load = useCallback(async () => {
    setError(null)
    try {
      const resp = await apiClient.get<ProcessingJobItem[]>('/v1/admin/jobs', {
        params: { status: statusFilter || undefined },
      })
      setJobs(resp.data)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar fila de processamento.'))
    } finally {
      setLoading(false)
    }
  }, [statusFilter])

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

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-jobs-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Fila de Processamento</h1>
          <p className="text-sm text-muted-foreground">
            Jobs persistidos no SurrealDB (leitura). Ações destrutivas/reexecução somente via serviços de domínio autorizados.
          </p>
        </div>
        <select
          className="rounded-md border bg-background px-2 py-2 text-sm"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Filtrar status"
        >
          <option value="">Todos os status</option>
          <option value="pending">pending</option>
          <option value="running">running</option>
          <option value="completed">completed</option>
          <option value="completed_with_warnings">completed_with_warnings</option>
          <option value="error">error</option>
          <option value="cancelled">cancelled</option>
          <option value="blocked_by_security">blocked_by_security</option>
        </select>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert">
          {error}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Jobs</CardTitle>
          <CardDescription>{loading ? 'Carregando...' : `${jobs.length} job(s)`}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {jobs.map((job) => (
            <div key={job.id} className="rounded-md border p-3 text-sm space-y-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">{job.job_type}</span>
                <div className="flex gap-1.5">
                  <Badge variant={job.status === 'running' ? 'default' : job.status === 'error' ? 'destructive' : 'secondary'}>
                    {job.status}
                  </Badge>
                  {job.status === 'running' && (
                    <Badge variant="outline">{Math.round(job.progress_pct || 0)}%</Badge>
                  )}
                </div>
              </div>
              <div className="text-xs text-muted-foreground break-all">
                {job.id} · doc {job.document_id}
              </div>
              <div className="text-xs text-muted-foreground">
                tentativas {job.attempts}/{job.max_attempts} · worker {job.worker_id || '—'} · prioridade {job.priority}
              </div>
              {job.error_message && <div className="text-xs text-destructive">{job.error_message}</div>}
            </div>
          ))}
          {!loading && jobs.length === 0 && <p className="text-sm text-muted-foreground">Nenhum job encontrado.</p>}
        </CardContent>
      </Card>
    </div>
  )
}

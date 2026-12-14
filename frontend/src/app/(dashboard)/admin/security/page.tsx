'use client'

import { useEffect, useState } from 'react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import apiClient from '@/lib/api/client'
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
  audit_chain_valid: boolean
  disk: { used_percent: number; level: string }
  last_tested_restore_at: string | null
}

export default function AdminSecurityCenterPage() {
  const [data, setData] = useState<SecurityCenterData | null>(null)
  const [simUser, setSimUser] = useState('')
  const [simPerm, setSimPerm] = useState('documents.read')
  const [simResult, setSimResult] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const loadData = async () => {
    try {
      const resp = await apiClient.get<SecurityCenterData>('/v1/admin/security-center')
      setData(resp.data)
    } catch {
      setError('Acesso restrito a administradores ou auditores autorizados.')
    }
  }

  useEffect(() => {
    void loadData()
  }, [])

  const runSimulation = async () => {
    if (!simUser.trim()) return
    const resp = await apiClient.get('/v1/admin/access/simulate', {
      params: { user_id: simUser.trim(), permission: simPerm.trim() },
    })
    setSimResult(
      `${resp.data.allowed ? 'PERMITIDO' : 'NEGADO'} (${resp.data.state}) — ${resp.data.reason}`
    )
  }

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
          <ShieldCheck className="h-6 w-6" /> Central de Segurança e Governança
        </h1>
        <p className="text-sm text-muted-foreground">
          Monitoramento de autenticação, auditoria encadeada, quarentena, comunicação externa e resposta a emergências.
        </p>
      </div>

      {error && <div className="rounded-md border border-destructive p-4 text-sm text-destructive">{error}</div>}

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
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Integridade & Comunicação</CardTitle>
            </CardHeader>
            <CardContent className="text-sm space-y-1">
              <div>Cadeia de Auditoria: <strong>{data.audit_chain_valid ? 'Íntegra' : 'VIOLADA'}</strong></div>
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
              <Button
                size="sm"
                variant={data.emergency_kill_switch ? 'destructive' : 'outline'}
                className="w-full"
                onClick={async () => {
                  await apiClient.post('/v1/admin/security-center/emergency', {
                    external_ai_kill_switch: !data.emergency_kill_switch,
                  })
                  await loadData()
                }}
              >
                {data.emergency_kill_switch ? 'Desativar Bloqueio Externo' : 'Bloquear IA Externa Agora'}
              </Button>
              <Button
                size="sm"
                variant={data.uploads_blocked ? 'destructive' : 'outline'}
                className="w-full"
                onClick={async () => {
                  await apiClient.post('/v1/admin/security-center/emergency', {
                    uploads_blocked: !data.uploads_blocked,
                  })
                  await loadData()
                }}
              >
                {data.uploads_blocked ? 'Liberar Uploads' : 'Suspender Novos Uploads'}
              </Button>
            </CardContent>
          </Card>
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Simulador de Permissões Efetivas</CardTitle>
          <CardDescription>Inspecione a regra determinante sem impersonar o usuário</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <Input
              className="max-w-xs"
              placeholder="user:..."
              value={simUser}
              onChange={(e) => setSimUser(e.target.value)}
            />
            <Input
              className="max-w-xs"
              placeholder="permissão (ex: documents.read)"
              value={simPerm}
              onChange={(e) => setSimPerm(e.target.value)}
            />
            <Button onClick={runSimulation}>Simular</Button>
          </div>
          {simResult && <p className="text-sm font-medium">{simResult}</p>}
        </CardContent>
      </Card>
    </div>
  )
}

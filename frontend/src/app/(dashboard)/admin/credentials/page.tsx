'use client'

import { useEffect, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface ProviderCredential {
  id: string
  name: string
  provider: string
  is_local?: boolean
  base_url?: string | null
  has_api_key?: boolean
  enabled: boolean
  models?: string[]
}

export default function AdminCredentialsPage() {
  const { permissions } = useAuth()
  const [credentials, setCredentials] = useState<ProviderCredential[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [form, setForm] = useState({
    name: '',
    provider: 'ollama',
    base_url: 'http://bucketows-ollama:11434',
    api_key: '',
    models: '',
    enabled: true,
  })

  const canRead = permissions.length === 0 || permissions.includes('ai.providers.read')
  const canManage = permissions.length === 0 || permissions.includes('ai.credentials.manage')

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const resp = await apiClient.get<ProviderCredential[]>('/v1/admin/providers/credentials')
      setCredentials(resp.data)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar credenciais.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (canRead) void load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canRead])

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setInfo(null)
    try {
      await apiClient.post('/v1/admin/providers/credentials', {
        name: form.name.trim(),
        provider: form.provider.trim(),
        api_key: form.api_key || null,
        base_url: form.base_url.trim() || null,
        enabled: form.enabled,
        models: form.models.split(',').map((m) => m.trim()).filter(Boolean),
      })
      setForm({ ...form, name: '', api_key: '', models: '' })
      setInfo('Credencial registrada com segredo criptografado.')
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao registrar credencial.'))
    }
  }

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para consultar credenciais de provedores.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-credentials-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Credenciais de Provedores</h1>
        <p className="text-sm text-muted-foreground">
          Chaves são armazenadas criptografadas (AES-256-GCM) e nunca retornam em texto claro pela API.
        </p>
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

      {canManage && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Registrar credencial</CardTitle>
            <CardDescription>O servidor valida SSRF e deriva is_local automaticamente.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleCreate} className="grid gap-3 md:grid-cols-2">
              <Input
                placeholder="Nome da credencial"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                required
              />
              <Input
                placeholder="Provedor (ollama, openai, etc.)"
                value={form.provider}
                onChange={(e) => setForm({ ...form, provider: e.target.value })}
                required
              />
              <Input
                placeholder="Base URL"
                value={form.base_url}
                onChange={(e) => setForm({ ...form, base_url: e.target.value })}
              />
              <Input
                type="password"
                placeholder="API key (opcional para local)"
                value={form.api_key}
                onChange={(e) => setForm({ ...form, api_key: e.target.value })}
                autoComplete="off"
              />
              <Input
                placeholder="Modelos (separados por vírgula)"
                value={form.models}
                onChange={(e) => setForm({ ...form, models: e.target.value })}
              />
              <div className="md:col-span-2 flex items-center justify-between gap-3">
                <label className="inline-flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={form.enabled}
                    onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                  />
                  Habilitada
                </label>
                <Button type="submit" disabled={!form.name.trim() || !form.provider.trim()}>
                  Registrar
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Credenciais registradas</CardTitle>
          <CardDescription>{loading ? 'Carregando...' : `${credentials.length} credencial(is)`}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {credentials.map((cred) => (
            <div key={cred.id} className="rounded-md border p-3 text-sm space-y-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">{cred.name}</span>
                <div className="flex gap-1.5">
                  <Badge variant="outline">{cred.provider}</Badge>
                  {cred.is_local ? <Badge variant="secondary">local</Badge> : <Badge variant="outline">externo</Badge>}
                  <Badge variant={cred.enabled ? 'default' : 'secondary'}>
                    {cred.enabled ? 'habilitada' : 'desabilitada'}
                  </Badge>
                  {cred.has_api_key && <Badge variant="outline">segredo configurado</Badge>}
                </div>
              </div>
              <div className="text-xs text-muted-foreground break-all">
                {cred.id} {cred.base_url ? `· ${cred.base_url}` : ''}
              </div>
              {(cred.models || []).length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {(cred.models || []).map((m) => (
                    <Badge key={m} variant="outline" className="text-[10px]">{m}</Badge>
                  ))}
                </div>
              )}
            </div>
          ))}
          {!loading && credentials.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhuma credencial registrada.</p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

'use client'

import { useCallback, useEffect, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'
import { SecretRevealDialog } from '@/components/admin/SecretRevealDialog'

interface ServiceAccount {
  id: string
  name: string
  active: boolean
  scopes: string[]
  library_ids: string[]
  created_at?: string | null
}

interface CatalogPermission {
  permission: string
  category_label: string
  description: string
}

interface CatalogResponse {
  categories: Array<{ key: string; label: string; permissions: CatalogPermission[] }>
}

interface TokenCreated {
  service_account_id: string
  token_id: string
  prefix: string
  token_once: string
}

const EXPIRY_OPTIONS = [1, 7, 30, 90, 180, 365]

export default function AdminServiceAccountsPage() {
  const { permissions } = useAuth()
  const [accounts, setAccounts] = useState<ServiceAccount[]>([])
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [createdToken, setCreatedToken] = useState<TokenCreated | null>(null)
  const [form, setForm] = useState({ name: '', scopes: [] as string[], expires_days: 30 })
  const [creating, setCreating] = useState(false)

  const canRead = permissions.includes('api.tokens.read')
  const canCreate = permissions.includes('api.tokens.create')
  const canRevoke = permissions.includes('api.tokens.revoke')

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [listResp, catResp] = await Promise.all([
        apiClient.get<ServiceAccount[]>('/v1/admin/tokens'),
        apiClient
          .get<CatalogResponse>('/v1/admin/permissions/catalog')
          .catch(() => ({ data: null as unknown as CatalogResponse })),
      ])
      setAccounts(listResp.data)
      setCatalog(catResp.data)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar contas de serviço.'))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (canRead) void load()
  }, [canRead, load])

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para consultar contas de serviço.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  const toggleScope = (perm: string, checked: boolean) => {
    setForm((prev) => ({
      ...prev,
      scopes: checked ? [...prev.scopes, perm] : prev.scopes.filter((p) => p !== perm),
    }))
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    if (creating) return
    setError(null)
    setInfo(null)
    setCreating(true)
    try {
      const resp = await apiClient.post<TokenCreated>('/v1/admin/tokens', {
        name: form.name.trim(),
        scopes: form.scopes,
        library_ids: [],
        expires_days: form.expires_days,
      })
      setCreatedToken(resp.data)
      setForm({ name: '', scopes: [], expires_days: 30 })
      setInfo('Conta de serviço criada. O token é exibido apenas uma vez.')
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao criar conta de serviço.'))
    } finally {
      setCreating(false)
    }
  }

  const revoke = async (account: ServiceAccount) => {
    if (!canRevoke) return
    setError(null)
    setInfo(null)
    try {
      const resp = await apiClient.post(`/v1/admin/tokens/${encodeURIComponent(account.id)}/revoke`)
      setInfo(`Conta de serviço revogada (${resp.data?.revoked_tokens ?? 0} token(s)).`)
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao revogar conta de serviço.'))
    }
  }

  const deactivate = async (account: ServiceAccount) => {
    if (!canRevoke) return
    setError(null)
    setInfo(null)
    try {
      await apiClient.patch(`/v1/admin/tokens/${encodeURIComponent(account.id)}`, { active: false })
      setInfo('Conta de serviço desativada.')
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao desativar conta de serviço.'))
    }
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-service-accounts-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Contas de Serviço</h1>
        <p className="text-sm text-muted-foreground">
          Tokens programáticos com escopos limitados, validade e revogação. O segredo só é exibido uma vez na criação.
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

      {createdToken && (
        <SecretRevealDialog
          title="Token de conta de serviço (exibido uma vez)"
          description={`Prefixo ${createdToken.prefix} · conta ${createdToken.service_account_id}`}
          secret={createdToken.token_once}
          expiresInfo={`Validade: ${form.expires_days} dias (ou conforme definido na criação) · uso programático.`}
          onClose={() => setCreatedToken(null)}
        />
      )}

      {canCreate && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Nova conta de serviço</CardTitle>
            <CardDescription>Selecione apenas os escopos mínimos necessários.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleCreate} className="space-y-3">
              <div className="grid gap-3 md:grid-cols-2">
                <Input
                  placeholder="Nome da conta de serviço"
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  aria-label="Nome da conta de serviço"
                  required
                />
                <select
                  className="rounded-md border bg-background px-2 py-2 text-sm"
                  value={form.expires_days}
                  onChange={(e) => setForm({ ...form, expires_days: Number(e.target.value) })}
                  aria-label="Validade em dias"
                >
                  {EXPIRY_OPTIONS.map((d) => (
                    <option key={d} value={d}>{d} dia(s)</option>
                  ))}
                </select>
              </div>
              <div className="space-y-2 max-h-64 overflow-y-auto border rounded-md p-3 text-xs">
                {(catalog?.categories || []).map((cat) => (
                  <div key={cat.key}>
                    <div className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">{cat.label}</div>
                    <div className="grid gap-1 sm:grid-cols-2">
                      {cat.permissions.map((perm) => (
                        <label key={perm.permission} className="inline-flex items-start gap-1.5" title={perm.description}>
                          <input
                            type="checkbox"
                            className="mt-0.5"
                            checked={form.scopes.includes(perm.permission)}
                            onChange={(e) => toggleScope(perm.permission, e.target.checked)}
                          />
                          <span className="font-mono">{perm.permission}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
              <Button type="submit" disabled={creating || !form.name.trim() || form.scopes.length === 0}>
                {creating ? 'Criando...' : 'Criar conta de serviço'}
              </Button>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Contas cadastradas</CardTitle>
          <CardDescription>{loading ? 'Carregando...' : `${accounts.length} conta(s) de serviço`}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {accounts.map((acc) => (
            <div key={acc.id} className="rounded-md border p-3 text-sm space-y-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-medium">{acc.name}</div>
                  <div className="text-xs text-muted-foreground">{acc.id}</div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant={acc.active ? 'default' : 'secondary'}>{acc.active ? 'ativa' : 'inativa'}</Badge>
                  {canRevoke && acc.active && (
                    <>
                      <Button type="button" size="sm" variant="outline" onClick={() => void deactivate(acc)}>
                        Desativar
                      </Button>
                      <Button type="button" size="sm" variant="outline" onClick={() => void revoke(acc)}>
                        Revogar tokens
                      </Button>
                    </>
                  )}
                </div>
              </div>
              <div className="flex flex-wrap gap-1">
                {acc.scopes.map((s) => (
                  <Badge key={s} variant="outline" className="text-[10px]">{s}</Badge>
                ))}
              </div>
            </div>
          ))}
          {!loading && accounts.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhuma conta de serviço cadastrada.</p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

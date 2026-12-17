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

interface ScopeItem {
  permission: string
  category: string
  category_label: string
  description: string
}

interface DelegableScopesResponse {
  system_scopes: ScopeItem[]
  document_scopes: ScopeItem[]
  requires_library_for_document_scopes: boolean
}

interface LibraryItem {
  id: string
  name: string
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
  const [scopes, setScopes] = useState<DelegableScopesResponse | null>(null)
  const [libraries, setLibraries] = useState<LibraryItem[]>([])
  const [librariesError, setLibrariesError] = useState<string | null>(null)
  const [catalogError, setCatalogError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [createdToken, setCreatedToken] = useState<(TokenCreated & { expiresDays: number }) | null>(null)
  const [form, setForm] = useState({ name: '', scopes: [] as string[], library_ids: [] as string[], expires_days: 30 })
  const [creating, setCreating] = useState(false)

  const canRead = permissions.includes('api.tokens.read')
  const canCreate = permissions.includes('api.tokens.create')
  const canRevoke = permissions.includes('api.tokens.revoke')

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const listResp = await apiClient.get<ServiceAccount[]>('/v1/admin/tokens')
      setAccounts(listResp.data)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar contas de serviço.'))
    } finally {
      setLoading(false)
    }
    if (canCreate) {
      try {
        const scopesResp = await apiClient.get<DelegableScopesResponse>('/v1/admin/tokens/delegable-scopes')
        setScopes(scopesResp.data)
        setCatalogError(null)
      } catch (err) {
        setScopes(null)
        setCatalogError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar os escopos delegáveis.'))
      }
    }
    if (canCreate) {
      // O endpoint /v1/libraries já filtra cada biblioteca pela autorização no próprio
      // recurso; não exigir `libraries.read` global permite delegar em bibliotecas
      // onde o operador tem permissão local (ex.: documents.read na biblioteca A).
      try {
        const libsResp = await apiClient.get<LibraryItem[]>('/v1/libraries')
        setLibraries(libsResp.data)
        setLibrariesError(null)
      } catch (err) {
        setLibraries([])
        setLibrariesError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar bibliotecas autorizadas.'))
      }
    }
  }, [canCreate])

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

  const allScopeItems: ScopeItem[] = [
    ...(scopes?.system_scopes || []),
    ...(scopes?.document_scopes || []),
  ]
  const documentScopeSet = new Set((scopes?.document_scopes || []).map((s) => s.permission))
  const selectedDocumentScopes = form.scopes.filter((s) => documentScopeSet.has(s))
  const hasDocumentScopes = selectedDocumentScopes.length > 0
  const documentScopesWithoutLibrary = hasDocumentScopes && form.library_ids.length === 0

  const toggleScope = (perm: string, checked: boolean) => {
    setForm((prev) => ({
      ...prev,
      scopes: checked ? [...prev.scopes, perm] : prev.scopes.filter((p) => p !== perm),
    }))
  }

  const toggleLibrary = (libId: string, checked: boolean) => {
    setForm((prev) => ({
      ...prev,
      library_ids: checked ? [...prev.library_ids, libId] : prev.library_ids.filter((id) => id !== libId),
    }))
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    if (creating) return
    setError(null)
    setInfo(null)
    if (form.scopes.length === 0) {
      setError('Selecione ao menos um escopo delegável.')
      return
    }
    if (hasDocumentScopes && form.library_ids.length === 0) {
      setError('Escopos documentais exigem ao menos uma biblioteca autorizada selecionada.')
      return
    }
    const expiresDays = form.expires_days
    setCreating(true)
    try {
      const resp = await apiClient.post<TokenCreated>('/v1/admin/tokens', {
        name: form.name.trim(),
        scopes: form.scopes,
        // Escopos exclusivamente de sistema podem ficar sem bibliotecas (conjunto vazio)
        library_ids: hasDocumentScopes ? form.library_ids : [],
        expires_days: expiresDays,
      })
      setCreatedToken({ ...resp.data, expiresDays })
      setForm({ name: '', scopes: [], library_ids: [], expires_days: 30 })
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
          Tokens programáticos com escopos delegáveis, bibliotecas autorizadas, validade e revogação.
          O segredo só é exibido uma vez na criação.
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
          expiresInfo={`Validade: ${createdToken.expiresDays} dias a partir da criação · uso programático.`}
          onClose={() => setCreatedToken(null)}
          fallbackFocusId="service-account-name"
        />
      )}

      {canCreate && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Nova conta de serviço</CardTitle>
            <CardDescription>
              Apenas escopos efetivamente delegáveis pelo seu perfil são exibidos. Escopos documentais exigem bibliotecas autorizadas.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {catalogError && (
              <div className="mb-3 rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert" data-testid="delegable-scopes-error">
                {catalogError} A criação de contas de serviço está indisponível até o catálogo ser carregado.
              </div>
            )}
            <form onSubmit={handleCreate} className="space-y-3">
              <div className="grid gap-3 md:grid-cols-2">
                <Input
                  id="service-account-name"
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

              {scopes && (
                <div className="space-y-3 max-h-72 overflow-y-auto border rounded-md p-3 text-xs">
                  <div>
                    <div className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-1">
                      Escopos de sistema (sem biblioteca)
                    </div>
                    <div className="grid gap-1 sm:grid-cols-2">
                      {scopes.system_scopes.map((perm) => (
                        <label key={perm.permission} className="inline-flex items-start gap-1.5" title={perm.description}>
                          <input
                            type="checkbox"
                            className="mt-0.5"
                            checked={form.scopes.includes(perm.permission)}
                            onChange={(e) => toggleScope(perm.permission, e.target.checked)}
                          />
                          <span>
                            <span className="font-mono">{perm.permission}</span>
                            <span className="block text-muted-foreground">{perm.description}</span>
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>
                  <div>
                    <div className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-1">
                      Escopos documentais (exigem bibliotecas autorizadas)
                    </div>
                    <div className="grid gap-1 sm:grid-cols-2">
                      {scopes.document_scopes.map((perm) => (
                        <label key={perm.permission} className="inline-flex items-start gap-1.5" title={perm.description}>
                          <input
                            type="checkbox"
                            className="mt-0.5"
                            checked={form.scopes.includes(perm.permission)}
                            onChange={(e) => toggleScope(perm.permission, e.target.checked)}
                          />
                          <span>
                            <span className="font-mono">{perm.permission}</span>
                            <span className="block text-muted-foreground">{perm.description}</span>
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {hasDocumentScopes && (
                <div className="space-y-2 border rounded-md p-3">
                  <div className="text-sm font-medium">Bibliotecas autorizadas para a conta</div>
                  {librariesError ? (
                    <p className="text-xs text-destructive" role="alert">{librariesError}</p>
                  ) : libraries.length === 0 ? (
                    <p className="text-xs text-muted-foreground">
                      Nenhuma biblioteca autorizada disponível para o seu perfil. Sem bibliotecas, escopos documentais não podem ser delegados.
                    </p>
                  ) : (
                    <div className="flex flex-wrap gap-3 text-xs">
                      {libraries.map((lib) => (
                        <label key={lib.id} className="inline-flex items-center gap-1.5">
                          <input
                            type="checkbox"
                            checked={form.library_ids.includes(lib.id)}
                            onChange={(e) => toggleLibrary(lib.id, e.target.checked)}
                          />
                          {lib.name}
                        </label>
                      ))}
                    </div>
                  )}
                  {documentScopesWithoutLibrary && (
                    <p className="text-xs text-destructive">Selecione ao menos uma biblioteca para os escopos documentais escolhidos.</p>
                  )}
                </div>
              )}

              <Button type="submit" disabled={creating || !scopes || !form.name.trim() || form.scopes.length === 0 || documentScopesWithoutLibrary}>
                {creating ? 'Criando...' : 'Criar conta de serviço'}
              </Button>
              {!scopes && !catalogError && <p className="text-xs text-muted-foreground">Carregando escopos delegáveis...</p>}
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
                {acc.library_ids.length > 0 ? (
                  <Badge variant="secondary" className="text-[10px]">{acc.library_ids.length} biblioteca(s)</Badge>
                ) : (
                  <Badge variant="outline" className="text-[10px]">somente sistema</Badge>
                )}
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

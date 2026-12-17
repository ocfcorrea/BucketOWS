'use client'

import { useEffect, useMemo, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'
import { StepUpDialog } from '@/components/admin/StepUpDialog'
import { SecretRevealDialog } from '@/components/admin/SecretRevealDialog'

interface AdminUser {
  id: string
  username: string
  full_name: string
  email?: string | null
  status: string
  mfa_enabled?: boolean
  created_at?: string
  last_login_at?: string | null
}

interface RoleItem {
  id: string
  name: string
  is_system_role?: boolean
  is_protected?: boolean
}

const EMPTY_CREATE = {
  username: '',
  full_name: '',
  email: '',
  password: '',
  role_ids: [] as string[],
}

export default function AdminUsersPage() {
  const { permissions } = useAuth()
  const [users, setUsers] = useState<AdminUser[]>([])
  const [roles, setRoles] = useState<RoleItem[]>([])
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [createForm, setCreateForm] = useState(EMPTY_CREATE)
  const [creating, setCreating] = useState(false)
  const [revealedRecovery, setRevealedRecovery] = useState<string | null>(null)

  // Fail-closed (DEF-007): ausência de permissões nunca autoriza.
  const canRead = permissions.includes('users.read')
  const canCreate = permissions.includes('users.create')
  const canDisable = permissions.includes('users.disable')
  const canRevoke = permissions.includes('users.revoke_sessions')
  const canRecovery = permissions.includes('users.reset_password')
  const canRoles = permissions.includes('roles.read')

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const usersResp = await apiClient.get<AdminUser[]>('/v1/admin/users')
      setUsers(usersResp.data)
      if (canRoles) {
        const rolesResp = await apiClient.get<RoleItem[]>('/v1/admin/roles')
        setRoles(rolesResp.data)
      }
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar usuários.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (canRead) void load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canRead])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return users
    return users.filter((u) =>
      [u.username, u.full_name, u.email || '', u.status, u.id].some((v) => v.toLowerCase().includes(q)),
    )
  }, [users, search])

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    if (creating) return
    setError(null)
    setInfo(null)
    setCreating(true)
    try {
      await apiClient.post('/v1/admin/users', {
        username: createForm.username.trim(),
        full_name: createForm.full_name.trim(),
        email: createForm.email.trim() || null,
        password: createForm.password,
        role_ids: createForm.role_ids,
      })
      setCreateForm(EMPTY_CREATE)
      setInfo('Usuário criado com sucesso.')
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao criar usuário.'))
    } finally {
      setCreating(false)
    }
  }

  const updateStatus = async (user: AdminUser, status: 'active' | 'inactive') => {
    setError(null)
    setInfo(null)
    try {
      await apiClient.patch(`/v1/admin/users/${encodeURIComponent(user.id)}/status`, { status })
      setInfo(`Status de ${user.username} atualizado para ${status}.`)
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao atualizar status do usuário.'))
    }
  }

  const revokeSessions = async (user: AdminUser) => {
    setError(null)
    setInfo(null)
    try {
      const resp = await apiClient.post(`/v1/admin/users/${encodeURIComponent(user.id)}/revoke-sessions`)
      setInfo(`${resp.data?.revoked_count ?? 0} sessão(ões) revogada(s) de ${user.username}.`)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao revogar sessões.'))
    }
  }

  const [recoveryTarget, setRecoveryTarget] = useState<AdminUser | null>(null)
  const [recoveryLabel, setRecoveryLabel] = useState('')

  const createRecoveryToken = (user: AdminUser) => {
    setError(null)
    setInfo(null)
    setRecoveryTarget(user)
  }

  const confirmRecoveryStepUp = async (stepUpPassword: string) => {
    if (!recoveryTarget) return
    try {
      const resp = await apiClient.post(
        `/v1/admin/users/${encodeURIComponent(recoveryTarget.id)}/recovery-token`,
        { step_up_password: stepUpPassword },
      )
      setRecoveryLabel(recoveryTarget.username)
      setRecoveryTarget(null)
      setRevealedRecovery(resp.data?.recovery_token || null)
      setInfo('Token de recuperação gerado. Ele é exibido apenas uma vez.')
    } catch (err) {
      throw new Error(getApiErrorMessage(err, (k) => k, 'Falha ao gerar token de recuperação.'))
    }
  }

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para listar usuários.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-users-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Usuários</h1>
          <p className="text-sm text-muted-foreground">
            Criação, ativação/desativação, revogação de sessões, recuperação e papéis.
          </p>
        </div>
        <Input
          className="max-w-xs"
          placeholder="Filtrar usuários..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          aria-label="Filtrar usuários"
        />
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
      {revealedRecovery && (
        <SecretRevealDialog
          title="Token de recuperação (uso único)"
          description={`Gerado para ${recoveryLabel}`}
          secret={revealedRecovery}
          expiresInfo="Validade: 30 minutos · uso único · não recuperável depois de fechar."
          onClose={() => {
            setRevealedRecovery(null)
            setRecoveryLabel('')
          }}
        />
      )}

      <StepUpDialog
        open={recoveryTarget !== null}
        title="Confirmar identidade (step-up)"
        description={`Informe sua senha atual para gerar o token de recuperação de ${recoveryTarget?.username ?? ''}.`}
        confirmLabel="Gerar token"
        onCancel={() => setRecoveryTarget(null)}
        onConfirm={confirmRecoveryStepUp}
      />

      {canCreate && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Novo usuário</CardTitle>
            <CardDescription>
              A senha segue a política oficial (mínimo 15 caracteres, sem conter o nome de usuário).
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleCreate} className="grid gap-3 md:grid-cols-2" noValidate>
              <Input
                placeholder="Usuário"
                value={createForm.username}
                onChange={(e) => setCreateForm({ ...createForm, username: e.target.value })}
                aria-label="Usuário"
                required
              />
              <Input
                placeholder="Nome completo"
                value={createForm.full_name}
                onChange={(e) => setCreateForm({ ...createForm, full_name: e.target.value })}
                aria-label="Nome completo"
                required
              />
              <Input
                type="email"
                placeholder="E-mail (opcional)"
                value={createForm.email}
                onChange={(e) => setCreateForm({ ...createForm, email: e.target.value })}
                aria-label="E-mail"
              />
              <Input
                type="password"
                placeholder="Senha (mínimo 15 caracteres)"
                value={createForm.password}
                onChange={(e) => setCreateForm({ ...createForm, password: e.target.value })}
                aria-label="Senha"
                required
              />
              {roles.length > 0 && (
                <div className="md:col-span-2 flex flex-wrap gap-3 text-sm">
                  {roles.map((role) => (
                    <label key={role.id} className="inline-flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={createForm.role_ids.includes(role.id)}
                        onChange={(e) =>
                          setCreateForm({
                            ...createForm,
                            role_ids: e.target.checked
                              ? [...createForm.role_ids, role.id]
                              : createForm.role_ids.filter((id) => id !== role.id),
                          })
                        }
                      />
                      {role.name}
                    </label>
                  ))}
                </div>
              )}
              <div className="md:col-span-2">
                <Button type="submit" disabled={creating || !createForm.username.trim() || !createForm.full_name.trim() || !createForm.password}>
                  {creating ? 'Criando...' : 'Criar usuário'}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Contas cadastradas</CardTitle>
          <CardDescription>{loading ? 'Carregando...' : `${filtered.length} usuário(s)`}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {filtered.map((user) => (
            <div key={user.id} className="rounded-md border p-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-medium">{user.full_name || user.username}</div>
                  <div className="text-xs text-muted-foreground">
                    {user.username} · {user.email || 'sem e-mail'} · {user.id}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant={user.status === 'active' ? 'default' : 'secondary'}>{user.status}</Badge>
                  {user.mfa_enabled && <Badge variant="outline">MFA</Badge>}
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                {canDisable && user.status === 'active' && (
                  <Button type="button" size="sm" variant="outline" onClick={() => void updateStatus(user, 'inactive')}>
                    Desativar
                  </Button>
                )}
                {canDisable && user.status !== 'active' && (
                  <Button type="button" size="sm" variant="outline" onClick={() => void updateStatus(user, 'active')}>
                    Ativar
                  </Button>
                )}
                {canRevoke && (
                  <Button type="button" size="sm" variant="outline" onClick={() => void revokeSessions(user)}>
                    Revogar sessões
                  </Button>
                )}
                {canRecovery && (
                  <Button type="button" size="sm" variant="outline" onClick={() => void createRecoveryToken(user)}>
                    Token de recuperação
                  </Button>
                )}
              </div>
            </div>
          ))}
          {!loading && filtered.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhum usuário encontrado.</p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

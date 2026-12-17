'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface RoleItem {
  id: string
  name: string
  description?: string
  is_system_role?: boolean
  is_protected?: boolean
  permissions?: string[]
  version?: number
}

interface UserItem {
  id: string
  username: string
  full_name?: string
}

interface GroupItem {
  id: string
  name: string
}

interface LibraryItem {
  id: string
  name: string
}

interface CatalogPermission {
  permission: string
  category: string
  category_label: string
  description: string
}

interface CatalogCategory {
  key: string
  label: string
  permissions: CatalogPermission[]
}

interface CatalogResponse {
  total: number
  permissions: CatalogPermission[]
  categories: CatalogCategory[]
}

interface AssignmentItem {
  id: string
  subject_type: 'user' | 'group'
  subject_id: string
  role_id: string
  scope_type: string
  scope_id: string
  granted_by?: string | null
  created_at?: string
}

export default function AdminRolesPage() {
  const { permissions } = useAuth()
  const [roles, setRoles] = useState<RoleItem[]>([])
  const [users, setUsers] = useState<UserItem[]>([])
  const [groups, setGroups] = useState<GroupItem[]>([])
  const [libraries, setLibraries] = useState<LibraryItem[]>([])
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null)
  const [assignments, setAssignments] = useState<AssignmentItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [assignmentsError, setAssignmentsError] = useState<string | null>(null)
  const [assignmentsLoaded, setAssignmentsLoaded] = useState(false)
  const [catalogError, setCatalogError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const loadSeqRef = useRef(0)
  const [newRole, setNewRole] = useState({ name: '', description: '', permissions: [] as string[] })
  const [assign, setAssign] = useState({
    subject_type: 'user' as 'user' | 'group',
    subject_id: '',
    role_id: '',
    scope_type: 'system',
    scope_id: 'system',
  })

  const canReadRoles = permissions.includes('roles.read')
  const canCreateRoles = permissions.includes('roles.create')
  const canAssign = permissions.includes('roles.assign')
  const canReadUsers = permissions.includes('users.read')
  const canReadLibraries = permissions.includes('libraries.read')

  const load = useCallback(async () => {
    const gen = ++loadSeqRef.current
    setLoading(true)
    setError(null)
    setAssignmentsError(null)
    setCatalogError(null)
    try {
      // Cada consulta é aplicada independentemente: falha de atribuições não descarta
      // papéis/catálogo já recebidos (e vice-versa), e o erro aparece na seção afetada.
      const [rolesRes, catalogRes, assignmentsRes] = await Promise.allSettled([
        apiClient.get<RoleItem[]>('/v1/admin/roles'),
        apiClient.get<CatalogResponse>('/v1/admin/permissions/catalog'),
        apiClient.get<AssignmentItem[]>('/v1/admin/roles/assignments'),
      ])
      if (gen !== loadSeqRef.current) return
      if (rolesRes.status === 'fulfilled') {
        setRoles(rolesRes.value.data)
      } else {
        setError(getApiErrorMessage(rolesRes.reason, (k) => k, 'Falha ao carregar papéis.'))
      }
      if (catalogRes.status === 'fulfilled') {
        setCatalog(catalogRes.value.data)
      } else {
        setCatalogError(getApiErrorMessage(catalogRes.reason, (k) => k, 'Falha ao carregar o catálogo de permissões.'))
      }
      if (assignmentsRes.status === 'fulfilled') {
        setAssignments(assignmentsRes.value.data)
        setAssignmentsLoaded(true)
      } else {
        setAssignmentsError(
          getApiErrorMessage(assignmentsRes.reason, (k) => k, 'Falha ao carregar atribuições.'),
        )
      }
      // Consultas auxiliares (seletores) — falha isolada não impede a tela
      if (canReadUsers) {
        const [usersRes, groupsRes] = await Promise.allSettled([
          apiClient.get<UserItem[]>('/v1/admin/users'),
          apiClient.get<GroupItem[]>('/v1/admin/groups'),
        ])
        if (gen !== loadSeqRef.current) return
        setUsers(usersRes.status === 'fulfilled' ? usersRes.value.data : [])
        setGroups(groupsRes.status === 'fulfilled' ? groupsRes.value.data : [])
      }
      if (canReadLibraries) {
        try {
          const libsRes = await apiClient.get<LibraryItem[]>('/v1/libraries')
          if (gen !== loadSeqRef.current) return
          setLibraries(libsRes.data)
        } catch {
          if (gen === loadSeqRef.current) setLibraries([])
        }
      }
    } finally {
      if (gen === loadSeqRef.current) setLoading(false)
    }
  }, [canReadUsers, canReadLibraries])

  useEffect(() => {
    if (canReadRoles) void load()
  }, [canReadRoles, load])

  const assignableRoles = useMemo(() => roles, [roles])
  const permissionDescription = useMemo(() => {
    const map: Record<string, string> = {}
    for (const p of catalog?.permissions || []) map[p.permission] = p.description
    return map
  }, [catalog])

  if (!canReadRoles) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para consultar papéis.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  const togglePerm = (perm: string, checked: boolean) => {
    setNewRole((prev) => ({
      ...prev,
      permissions: checked ? [...prev.permissions, perm] : prev.permissions.filter((p) => p !== perm),
    }))
  }

  const handleCreateRole = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setInfo(null)
    try {
      await apiClient.post('/v1/admin/roles', {
        name: newRole.name.trim(),
        description: newRole.description.trim(),
        permissions: newRole.permissions,
        applicable_scopes: ['library', 'folder'],
      })
      setNewRole({ name: '', description: '', permissions: [] })
      setInfo('Papel personalizado criado com sucesso.')
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao criar papel.'))
    }
  }

  const handleAssign = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setInfo(null)
    if (!assign.subject_id || !assign.role_id) {
      setError('Selecione o sujeito, o papel e o escopo.')
      return
    }
    if (assign.scope_type !== 'system' && !assign.scope_id) {
      setError('Selecione o recurso do escopo.')
      return
    }
    try {
      await apiClient.post('/v1/admin/roles/assign', {
        subject_type: assign.subject_type,
        subject_id: assign.subject_id,
        role_id: assign.role_id,
        scope_type: assign.scope_type,
        scope_id: assign.scope_type === 'system' ? 'system' : assign.scope_id,
      })
      setInfo('Papel atribuído com sucesso.')
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao atribuir papel.'))
    }
  }

  const handleRevoke = async (assignment: AssignmentItem) => {
    setError(null)
    setInfo(null)
    try {
      await apiClient.delete(`/v1/admin/roles/assignments/${encodeURIComponent(assignment.id)}`)
      setInfo('Atribuição revogada.')
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao revogar atribuição.'))
    }
  }

  const subjectLabel = (a: AssignmentItem) => {
    if (a.subject_type === 'user') {
      const u = users.find((x) => x.id === a.subject_id)
      return u ? `${u.username} (${u.full_name || u.id})` : a.subject_id
    }
    const g = groups.find((x) => x.id === a.subject_id)
    return g ? g.name : a.subject_id
  }
  const roleLabel = (roleId: string) => roles.find((r) => r.id === roleId)?.name || roleId
  const scopeLabel = (a: AssignmentItem) => {
    if (a.scope_type === 'system') return 'Sistema'
    if (a.scope_type === 'library') {
      const l = libraries.find((x) => x.id === a.scope_id)
      return `Biblioteca: ${l?.name || a.scope_id}`
    }
    return `${a.scope_type}: ${a.scope_id}`
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-roles-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Papéis e Permissões</h1>
        <p className="text-sm text-muted-foreground">
          Catálogo oficial de permissões do backend, papéis nativos protegidos, papéis personalizados e atribuições.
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

      {canCreateRoles && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Novo papel personalizado</CardTitle>
            <CardDescription>
              Selecione permissões do catálogo oficial ({catalog?.total ?? '—'} permissões) dentro do seu próprio teto de privilégios.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {catalogError && (
              <div className="mb-3 rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert">
                {catalogError}
              </div>
            )}
            <form onSubmit={handleCreateRole} className="space-y-3">
              <div className="grid gap-3 md:grid-cols-2">
                <Input
                  placeholder="Nome do papel"
                  value={newRole.name}
                  onChange={(e) => setNewRole({ ...newRole, name: e.target.value })}
                  required
                />
                <Input
                  placeholder="Descrição"
                  value={newRole.description}
                  onChange={(e) => setNewRole({ ...newRole, description: e.target.value })}
                />
              </div>
              <div className="space-y-3 max-h-80 overflow-y-auto border rounded-md p-3">
                {(catalog?.categories || []).map((cat) => (
                  <div key={cat.key}>
                    <div className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-1">
                      {cat.label}
                    </div>
                    <div className="grid gap-1.5 sm:grid-cols-2">
                      {cat.permissions.map((perm) => (
                        <label key={perm.permission} className="flex items-start gap-2 text-xs" title={perm.description}>
                          <input
                            type="checkbox"
                            className="mt-0.5"
                            checked={newRole.permissions.includes(perm.permission)}
                            onChange={(e) => togglePerm(perm.permission, e.target.checked)}
                          />
                          <span>
                            <span className="font-mono">{perm.permission}</span>
                            <span className="block text-muted-foreground">{perm.description}</span>
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
              <Button type="submit" disabled={!newRole.name.trim() || newRole.permissions.length === 0}>
                Criar papel
              </Button>
            </form>
          </CardContent>
        </Card>
      )}

      {canAssign && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Atribuir papel</CardTitle>
            <CardDescription>Selecione o sujeito, o papel e o escopo (recurso autorizado).</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleAssign} className="grid gap-3 md:grid-cols-5">
              <select
                className="rounded-md border bg-background px-2 py-2 text-sm"
                value={assign.subject_type}
                onChange={(e) => setAssign({ ...assign, subject_type: e.target.value as 'user' | 'group', subject_id: '' })}
                aria-label="Tipo de sujeito"
              >
                <option value="user">Usuário</option>
                <option value="group">Grupo</option>
              </select>
              <select
                className="rounded-md border bg-background px-2 py-2 text-sm"
                value={assign.subject_id}
                onChange={(e) => setAssign({ ...assign, subject_id: e.target.value })}
                aria-label="Sujeito"
                required
              >
                <option value="">Selecione</option>
                {assign.subject_type === 'user'
                  ? users.map((u) => (
                      <option key={u.id} value={u.id}>{u.username} — {u.full_name || u.id}</option>
                    ))
                  : groups.map((g) => (
                      <option key={g.id} value={g.id}>{g.name}</option>
                    ))}
              </select>
              <select
                className="rounded-md border bg-background px-2 py-2 text-sm"
                value={assign.role_id}
                onChange={(e) => setAssign({ ...assign, role_id: e.target.value })}
                aria-label="Papel"
                required
              >
                <option value="">Selecione papel</option>
                {assignableRoles.map((r) => (
                  <option key={r.id} value={r.id}>{r.name}</option>
                ))}
              </select>
              <select
                className="rounded-md border bg-background px-2 py-2 text-sm"
                value={assign.scope_type}
                onChange={(e) =>
                  setAssign({
                    ...assign,
                    scope_type: e.target.value,
                    scope_id: e.target.value === 'system' ? 'system' : '',
                  })
                }
                aria-label="Tipo de escopo"
              >
                <option value="system">Sistema</option>
                <option value="library">Biblioteca</option>
                <option value="folder">Pasta/avulso</option>
                <option value="document">Documento/avulso</option>
              </select>
              {assign.scope_type === 'system' ? (
                <Input value="Sistema" readOnly aria-label="Escopo" />
              ) : assign.scope_type === 'library' ? (
                <select
                  className="rounded-md border bg-background px-2 py-2 text-sm"
                  value={assign.scope_id}
                  onChange={(e) => setAssign({ ...assign, scope_id: e.target.value })}
                  aria-label="Biblioteca"
                >
                  <option value="">Selecione biblioteca</option>
                  {libraries.map((l) => (
                    <option key={l.id} value={l.id}>{l.name}</option>
                  ))}
                </select>
              ) : (
                <Input
                  placeholder={assign.scope_type === 'folder' ? 'ID da pasta' : 'ID do documento'}
                  value={assign.scope_id}
                  onChange={(e) => setAssign({ ...assign, scope_id: e.target.value })}
                  aria-label="Recurso do escopo"
                />
              )}
              <div className="md:col-span-5">
                <Button type="submit" disabled={!assign.subject_id || !assign.role_id}>
                  Atribuir
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Atribuições vigentes</CardTitle>
          <CardDescription data-testid="assignments-count">
            {loading
              ? 'Carregando...'
              : !assignmentsLoaded
                ? 'Atribuições indisponíveis'
                : assignmentsError
                  ? `${assignments.length} atribuição(ões) (desatualizadas)`
                  : `${assignments.length} atribuição(ões)`}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {assignmentsError && (
            <div className="rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert">
              {assignmentsError}
            </div>
          )}
          {assignments.map((a) => (
            <div key={a.id} className="rounded-md border p-2 flex flex-wrap items-center justify-between gap-2 text-sm">
              <div className="min-w-0">
                <div className="font-medium">
                  {subjectLabel(a)} → {roleLabel(a.role_id)}
                </div>
                <div className="text-xs text-muted-foreground">
                  {a.subject_type} · {scopeLabel(a)}
                </div>
              </div>
              {canAssign && (
                <Button type="button" size="sm" variant="outline" onClick={() => void handleRevoke(a)}>
                  Revogar
                </Button>
              )}
            </div>
          ))}
          {!loading && assignmentsLoaded && !assignmentsError && assignments.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhuma atribuição registrada.</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Papéis cadastrados</CardTitle>
          <CardDescription>{loading ? 'Carregando...' : `${roles.length} papel(éis)`}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {roles.map((role) => (
            <div key={role.id} className="rounded-md border p-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-medium">{role.name}</div>
                  <div className="text-xs text-muted-foreground">{role.id}</div>
                </div>
                <div className="flex items-center gap-1.5">
                  {role.is_system_role && <Badge variant="secondary">sistema</Badge>}
                  {role.is_protected && <Badge variant="outline">protegido</Badge>}
                </div>
              </div>
              {role.description && <p className="text-xs">{role.description}</p>}
              <div className="flex flex-wrap gap-1">
                {(role.permissions || []).slice(0, 12).map((perm) => (
                  <span key={perm} title={permissionDescription[perm] || perm}>
                    <Badge variant="outline" className="text-[10px]">{perm}</Badge>
                  </span>
                ))}
                {(role.permissions || []).length > 12 && (
                  <Badge variant="outline" className="text-[10px]">+{(role.permissions || []).length - 12}</Badge>
                )}
              </div>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  )
}

'use client'

import { useEffect, useMemo, useState } from 'react'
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

const KNOWN_PERMISSIONS = [
  'libraries.read',
  'libraries.create',
  'libraries.update',
  'libraries.manage_access',
  'documents.read_metadata',
  'documents.preview',
  'documents.read',
  'documents.upload',
  'documents.download',
  'documents.export',
  'documents.move',
  'documents.delete',
  'documents.restore',
  'documents.purge',
  'documents.reprocess',
  'ai.search',
  'ai.chat.local',
  'ai.chat.external',
  'chats.create',
  'chats.read_own',
  'users.read',
  'roles.read',
  'audit.read',
  'system.health.read',
  'system.security.read',
  'system.security.update',
  'system.settings.read',
  'system.settings.update',
  'jobs.read',
  'backup.read',
]

export default function AdminRolesPage() {
  const { permissions } = useAuth()
  const [roles, setRoles] = useState<RoleItem[]>([])
  const [users, setUsers] = useState<UserItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [newRole, setNewRole] = useState({ name: '', description: '', permissions: [] as string[] })
  const [assign, setAssign] = useState({ subject_id: '', role_id: '', scope_type: 'system', scope_id: 'system' })

  const canReadRoles = permissions.length === 0 || permissions.includes('roles.read')
  const canCreateRoles = permissions.length === 0 || permissions.includes('roles.create')
  const canAssign = permissions.length === 0 || permissions.includes('roles.assign')
  const canReadUsers = permissions.length === 0 || permissions.includes('users.read')

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const rolesResp = await apiClient.get<RoleItem[]>('/v1/admin/roles')
      setRoles(rolesResp.data)
      if (canReadUsers) {
        try {
          const usersResp = await apiClient.get<UserItem[]>('/v1/admin/users')
          setUsers(usersResp.data)
        } catch {
          setUsers([])
        }
      }
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar papéis.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (canReadRoles) void load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canReadRoles])

  const assignableRoles = useMemo(() => roles, [roles])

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
    try {
      await apiClient.post('/v1/admin/roles/assign', assign)
      setInfo('Papel atribuído com sucesso.')
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao atribuir papel.'))
    }
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-roles-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Papéis e Permissões</h1>
        <p className="text-sm text-muted-foreground">
          Papéis nativos protegidos e papéis personalizados com permissões explícitas.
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
            <CardDescription>Selecione permissões dentro do seu próprio teto de privilégios.</CardDescription>
          </CardHeader>
          <CardContent>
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
              <div className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3 text-xs">
                {KNOWN_PERMISSIONS.map((perm) => (
                  <label key={perm} className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={newRole.permissions.includes(perm)}
                      onChange={(e) => togglePerm(perm, e.target.checked)}
                    />
                    {perm}
                  </label>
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
            <CardDescription>Atribua um papel a um usuário em escopo de sistema.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleAssign} className="grid gap-3 md:grid-cols-4">
              <select
                className="rounded-md border bg-background px-2 py-2 text-sm"
                value={assign.subject_id}
                onChange={(e) => setAssign({ ...assign, subject_id: e.target.value })}
                aria-label="Usuário"
                required
              >
                <option value="">Selecione usuário</option>
                {users.map((u) => (
                  <option key={u.id} value={u.id}>{u.username} ({u.id})</option>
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
                onChange={(e) => setAssign({ ...assign, scope_type: e.target.value })}
                aria-label="Tipo de escopo"
              >
                <option value="system">system</option>
                <option value="library">library</option>
                <option value="folder">folder</option>
                <option value="document">document</option>
              </select>
              <Input
                placeholder="scope_id (system, library:..., etc.)"
                value={assign.scope_id}
                onChange={(e) => setAssign({ ...assign, scope_id: e.target.value })}
                aria-label="ID do escopo"
              />
              <div className="md:col-span-4">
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
                  <Badge key={perm} variant="outline" className="text-[10px]">{perm}</Badge>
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

'use client'

import { useEffect, useState } from 'react'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface GroupItem {
  id: string
  name: string
  description?: string
  member_user_ids?: string[]
}

interface UserItem {
  id: string
  username: string
  full_name?: string
  status?: string
}

export default function AdminGroupsPage() {
  const { permissions } = useAuth()
  const [users, setUsers] = useState<UserItem[]>([])
  const [groups, setGroups] = useState<GroupItem[]>([])
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [memberIds, setMemberIds] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  const canRead = permissions.length === 0 || permissions.includes('users.read')
  const canCreate = permissions.length === 0 || permissions.includes('users.update')

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const [usersRes, groupsRes] = await Promise.all([
        apiClient.get<UserItem[]>('/v1/admin/users'),
        apiClient.get<GroupItem[]>('/v1/admin/groups'),
      ])
      setUsers(usersRes.data)
      setGroups(groupsRes.data)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar dados de grupos.'))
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
      await apiClient.post<GroupItem>('/v1/admin/groups', {
        name: name.trim(),
        description: description.trim(),
        member_user_ids: memberIds,
      })
      setName('')
      setDescription('')
      setMemberIds([])
      setInfo('Grupo criado com sucesso.')
      await load()
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao criar grupo.'))
    }
  }

  if (!canRead) {
    return (
      <div className="h-full overflow-y-auto p-6">
        <Card className="max-w-xl">
          <CardHeader>
            <CardTitle>Acesso restrito</CardTitle>
            <CardDescription>Sua conta não possui permissão para gerenciar grupos.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    )
  }

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="admin-groups-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Grupos</h1>
        <p className="text-sm text-muted-foreground">
          Agrupamento de usuários para atribuição de papéis e regras de acesso.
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

      {canCreate && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Novo grupo</CardTitle>
            <CardDescription>Escolha os usuários membros iniciais (opcional).</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleCreate} className="space-y-3">
              <div className="grid gap-3 md:grid-cols-2">
                <Input
                  placeholder="Nome do grupo"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  aria-label="Nome do grupo"
                  required
                />
                <Input
                  placeholder="Descrição (opcional)"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  aria-label="Descrição do grupo"
                />
              </div>
              <div className="flex flex-wrap gap-3 text-sm">
                {users.map((u) => (
                  <label key={u.id} className="inline-flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={memberIds.includes(u.id)}
                      onChange={(e) =>
                        setMemberIds((prev) =>
                          e.target.checked ? [...prev, u.id] : prev.filter((id) => id !== u.id),
                        )
                      }
                    />
                    {u.username}
                  </label>
                ))}
              </div>
              <Button type="submit" disabled={!name.trim()}>
                Criar grupo
              </Button>
            </form>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Grupos cadastrados</CardTitle>
          <CardDescription>
            {loading ? 'Carregando...' : `${groups.length} grupo(s) persistido(s) no SurrealDB`}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {!loading && groups.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhum grupo cadastrado.</p>
          )}
          {groups.map((group) => (
            <div key={group.id} className="rounded-md border p-3 text-sm">
              <div className="font-medium">{group.name}</div>
              <div className="text-xs text-muted-foreground">
                {group.id} · {group.member_user_ids?.length ?? 0} membro(s)
              </div>
              {group.description && <div className="text-xs mt-1">{group.description}</div>}
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  )
}

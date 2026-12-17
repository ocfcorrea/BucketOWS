'use client'

import { useEffect, useMemo, useState } from 'react'
import Link from 'next/link'
import apiClient from '@/lib/api/client'
import { useAuth } from '@/lib/hooks/use-auth'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import {
  Captions,
  FileText,
  FolderOpen,
  MessageSquare,
  Plus,
  Search,
  ShieldCheck,
  Upload,
} from 'lucide-react'
import { getApiErrorMessage } from '@/lib/utils/error-handler'

interface LibraryItem {
  id: string
  name: string
  description?: string
  kind: string
  classification: string
}

interface DocumentItem {
  id: string
  title: string
  format: string
  status: string
  quarantine_status: string
  updated_at?: string
  created_at?: string
}

interface ChatSummary {
  id: string
  title: string
  updated_at?: string
  created_at?: string
}

export default function DashboardPage() {
  const { user, permissions } = useAuth()
  const [libraries, setLibraries] = useState<LibraryItem[]>([])
  const [documents, setDocuments] = useState<DocumentItem[]>([])
  const [chats, setChats] = useState<ChatSummary[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    const load = async () => {
      setLoading(true)
      setError(null)
      const [libsRes, docsRes, chatsRes] = await Promise.allSettled([
        apiClient.get<LibraryItem[]>('/v1/libraries'),
        apiClient.get<DocumentItem[]>('/v1/documents'),
        permissions.includes('chats.read_own') || permissions.length > 0
          ? apiClient.get<ChatSummary[]>('/v1/chats')
          : Promise.resolve({ data: [] as ChatSummary[] }),
      ])
      if (!active) return
      if (libsRes.status === 'fulfilled') {
        setLibraries(libsRes.value.data)
      } else {
        setError(getApiErrorMessage(libsRes.reason, (k) => k, 'Erro ao carregar bibliotecas.'))
      }
      if (docsRes.status === 'fulfilled') {
        setDocuments(docsRes.value.data)
      }
      if (chatsRes.status === 'fulfilled') {
        setChats(chatsRes.value.data)
      }
      setLoading(false)
    }
    void load()
    return () => {
      active = false
    }
  }, [permissions])

  const stats = useMemo(
    () => ({
      libraries: libraries.length,
      documents: documents.filter((d) => d.status !== 'quarantined').length,
      processing: documents.filter((d) => d.status === 'processing' || d.status === 'queued').length,
      quarantined: documents.filter((d) => d.status === 'quarantined').length,
      chats: chats.length,
    }),
    [libraries, documents, chats],
  )

  const recentDocuments = useMemo(
    () =>
      [...documents]
        .sort((a, b) => String(b.updated_at || b.created_at || '').localeCompare(String(a.updated_at || a.created_at || '')))
        .slice(0, 6),
    [documents],
  )

  const canSearch = permissions.length === 0 || permissions.includes('ai.search')

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="dashboard-page">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            Olá{user?.full_name ? `, ${user.full_name.split(' ')[0]}` : ''}
          </h1>
          <p className="text-sm text-muted-foreground">
            Visão geral do seu espaço no BucketOWS — apenas recursos autorizados para sua conta.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button asChild size="sm">
            <Link href="/library">
              <Plus className="h-4 w-4 mr-1" /> Nova biblioteca
            </Link>
          </Button>
          <Button asChild size="sm" variant="outline">
            <Link href="/library">
              <Upload className="h-4 w-4 mr-1" /> Enviar documento
            </Link>
          </Button>
          {canSearch && (
            <Button asChild size="sm" variant="outline">
              <Link href="/search">
                <Search className="h-4 w-4 mr-1" /> Pesquisar
              </Link>
            </Button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm text-destructive" role="alert">
          {error}
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Bibliotecas acessíveis</CardDescription>
            <CardTitle className="text-3xl">{loading ? '—' : stats.libraries}</CardTitle>
          </CardHeader>
          <CardContent>
            <Link href="/library" className="text-xs text-primary inline-flex items-center gap-1">
              <FolderOpen className="h-3 w-3" /> Abrir bibliotecas
            </Link>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Documentos disponíveis</CardDescription>
            <CardTitle className="text-3xl">{loading ? '—' : stats.documents}</CardTitle>
          </CardHeader>
          <CardContent>
            <span className="text-xs text-muted-foreground">{stats.processing} em processamento/fila</span>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Em quarentena</CardDescription>
            <CardTitle className="text-3xl">{loading ? '—' : stats.quarantined}</CardTitle>
          </CardHeader>
          <CardContent>
            <span className="text-xs text-muted-foreground inline-flex items-center gap-1">
              <ShieldCheck className="h-3 w-3" /> Verificação ClamAV ativa
            </span>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Conversas</CardDescription>
            <CardTitle className="text-3xl">{loading ? '—' : stats.chats}</CardTitle>
          </CardHeader>
          <CardContent>
            <span className="text-xs text-muted-foreground inline-flex items-center gap-1">
              <MessageSquare className="h-3 w-3" /> Histórico persistido
            </span>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <FileText className="h-4 w-4" /> Documentos recentes
            </CardTitle>
            <CardDescription>Atualizados mais recentemente nas bibliotecas autorizadas</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {loading && <p className="text-sm text-muted-foreground">Carregando...</p>}
            {!loading && recentDocuments.length === 0 && (
              <p className="text-sm text-muted-foreground">Nenhum documento acessível ainda. Envie um arquivo na biblioteca.</p>
            )}
            {recentDocuments.map((doc) => (
              <div key={doc.id} className="flex items-center justify-between gap-2 rounded-md border p-2 text-sm">
                <div className="min-w-0">
                  <div className="truncate font-medium">{doc.title}</div>
                  <div className="text-xs text-muted-foreground">.{doc.format} · {doc.status}</div>
                </div>
                <Badge variant="outline">{doc.quarantine_status}</Badge>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Captions className="h-4 w-4" /> Ações rápidas e atividade
            </CardTitle>
            <CardDescription>Atalhos para os módulos operacionais</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            <Link className="block rounded-md border p-2 hover:bg-muted" href="/transcripts">
              Transcrições de áudio e vídeo
            </Link>
            <Link className="block rounded-md border p-2 hover:bg-muted" href="/search">
              Pesquisa semântica e híbrida
            </Link>
            <Link className="block rounded-md border p-2 hover:bg-muted" href="/account">
              Minha conta, sessões e segurança
            </Link>
            <Link className="block rounded-md border p-2 hover:bg-muted" href="/admin">
              Administração (somente se autorizado)
            </Link>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}

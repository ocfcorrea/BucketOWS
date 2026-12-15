'use client'

import { useEffect, useRef, useState } from 'react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import apiClient from '@/lib/api/client'
import { getCsrfToken } from '@/lib/auth-token'
import { Download, FolderPlus, Library, MessageSquare, Search, Shield, Square, Trash2, Upload } from 'lucide-react'

interface LibraryItem {
  id: string
  name: string
  kind: string
  classification: string
}

interface DocumentItem {
  id: string
  title: string
  format: string
  status: string
  quarantine_status: string
  effective_classification?: string
  deleted_at?: string | null
}

interface SearchHitItem {
  chunk_id: string
  document_id: string
  document_title: string
  content: string
  classification: string
  score: number
}

interface ChatSessionItem {
  id: string
  title: string
  scope_library_ids: string[]
}

interface ChatMsgItem {
  id: string
  role: 'user' | 'assistant'
  content: string
  citations?: Array<{ chunk_id: string; document_id: string; document_title: string }>
}

export default function LibraryPage() {
  const [libraries, setLibraries] = useState<LibraryItem[]>([])
  const [selectedLibrary, setSelectedLibrary] = useState<string>('')
  const [documents, setDocuments] = useState<DocumentItem[]>([])
  const [newLibName, setNewLibName] = useState('')
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [showTrash, setShowTrash] = useState(false)

  // Pesquisa Semântica / Híbrida (API v1)
  const [searchQuery, setSearchQuery] = useState('')
  const [searchHits, setSearchHits] = useState<SearchHitItem[]>([])
  const [searching, setSearching] = useState(false)

  // Chat RAG com Streaming SSE real (API v1)
  const [sessions, setSessions] = useState<ChatSessionItem[]>([])
  const [activeSessionId, setActiveSessionId] = useState<string>('')
  const [chatMessages, setChatMessages] = useState<ChatMsgItem[]>([])
  const [chatQuestion, setChatQuestion] = useState('')
  const [streamingAnswer, setStreamingAnswer] = useState('')
  const [isStreaming, setIsStreaming] = useState(false)
  const abortRef = useRef<AbortController | null>(null)

  const loadLibraries = async () => {
    const resp = await apiClient.get<LibraryItem[]>('/v1/libraries')
    setLibraries(resp.data)
    if (!selectedLibrary && resp.data.length > 0) {
      setSelectedLibrary(resp.data[0].id)
    }
  }

  const loadDocuments = async (libId: string, trashed: boolean) => {
    if (!libId) return
    const resp = await apiClient.get<DocumentItem[]>('/v1/documents', {
      params: { library_id: libId, include_trashed: trashed },
    })
    setDocuments(resp.data)
  }

  const loadSessions = async () => {
    try {
      const resp = await apiClient.get<ChatSessionItem[]>('/v1/chats')
      setSessions(resp.data)
      if (!activeSessionId && resp.data.length > 0) {
        setActiveSessionId(resp.data[0].id)
      }
    } catch {
      // Silencioso caso usuário não possua permissão de chat
    }
  }

  const loadMessages = async (sessionId: string) => {
    if (!sessionId) return
    try {
      const resp = await apiClient.get<ChatMsgItem[]>(`/v1/chats/${encodeURIComponent(sessionId)}/messages`)
      setChatMessages(resp.data)
    } catch {
      setChatMessages([])
    }
  }

  useEffect(() => {
    void loadLibraries().catch(() => setStatusMsg('Erro ao carregar bibliotecas.'))
    void loadSessions()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    if (selectedLibrary) {
      void loadDocuments(selectedLibrary, showTrash).catch(() =>
        setStatusMsg('Erro ao carregar documentos.')
      )
    }
  }, [selectedLibrary, showTrash])

  useEffect(() => {
    if (activeSessionId) {
      void loadMessages(activeSessionId)
    }
  }, [activeSessionId])

  const handleCreateLibrary = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newLibName.trim()) return
    await apiClient.post('/v1/libraries', {
      name: newLibName.trim(),
      kind: 'private',
      classification: 'internal',
    })
    setNewLibName('')
    await loadLibraries()
  }

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file || !selectedLibrary) return
    const form = new FormData()
    form.append('library_id', selectedLibrary)
    form.append('file', file)
    try {
      const resp = await apiClient.post('/v1/documents/upload', form)
      setStatusMsg(
        `Upload processado (${resp.data?.quarantine?.status || 'ok'}): ${resp.data?.quarantine?.reason || ''}`
      )
      await loadDocuments(selectedLibrary, showTrash)
    } catch {
      setStatusMsg('Upload bloqueado ou recusado pela quarentena.')
    }
  }

  const handleDownload = async (doc: DocumentItem) => {
    try {
      const resp = await apiClient.get(`/v1/documents/${encodeURIComponent(doc.id)}/download`, {
        responseType: 'blob',
      })
      const url = URL.createObjectURL(resp.data)
      const a = document.createElement('a')
      a.href = url
      a.download = `${doc.title || 'documento'}.${doc.format || 'bin'}`
      a.click()
      URL.revokeObjectURL(url)
    } catch {
      setStatusMsg('Download negado ou arquivo indisponível.')
    }
  }

  const handleSearch = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!searchQuery.trim() || !selectedLibrary) return
    setSearching(true)
    try {
      const resp = await apiClient.post<{ hits: SearchHitItem[] }>('/v1/search', {
        query: searchQuery.trim(),
        library_ids: [selectedLibrary],
        limit: 10,
      })
      setSearchHits(resp.data.hits || [])
    } catch {
      setStatusMsg('Erro ao executar pesquisa semântica.')
    } finally {
      setSearching(false)
    }
  }

  const handleAskStream = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!chatQuestion.trim() || !selectedLibrary || isStreaming) return

    let sid = activeSessionId
    if (!sid) {
      const sessResp = await apiClient.post<ChatSessionItem>('/v1/chats', {
        title: `Consulta (${chatQuestion.trim().slice(0, 40)})`,
        library_ids: [selectedLibrary],
        mode: 'library_only',
      })
      sid = sessResp.data.id
      setActiveSessionId(sid)
      setSessions((prev) => [sessResp.data, ...prev])
    }

    const questionText = chatQuestion.trim()
    setChatQuestion('')
    setIsStreaming(true)
    setStreamingAnswer('')
    const controller = new AbortController()
    abortRef.current = controller

    try {
      const csrf = getCsrfToken()
      const resp = await fetch('/api/v1/chats/execute/stream', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
        },
        body: JSON.stringify({ session_id: sid, question: questionText }),
        signal: controller.signal,
      })
      if (!resp.ok || !resp.body) {
        const err = await resp.json().catch(() => ({}))
        setStatusMsg(err.detail || `Erro no streaming de chat (${resp.status}).`)
        return
      }
      const reader = resp.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''
      let acc = ''
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        const lines = buffer.split('\n\n')
        buffer = lines.pop() || ''
        for (const block of lines) {
          const dataLine = block.split('\n').find((l) => l.startsWith('data: '))
          if (!dataLine) continue
          const evt = JSON.parse(dataLine.slice(6))
          if (evt.type === 'token' && typeof evt.delta === 'string') {
            acc += evt.delta
            setStreamingAnswer(acc)
          } else if (evt.type === 'error') {
            setStatusMsg(evt.detail || 'Erro durante geração.')
          } else if (evt.type === 'done') {
            await loadMessages(sid)
            setStreamingAnswer('')
          }
        }
      }
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') {
        setStatusMsg('Streaming cancelado pelo usuário.')
      } else {
        setStatusMsg('Falha na conexão de streaming SSE.')
      }
    } finally {
      setIsStreaming(false)
      abortRef.current = null
    }
  }

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-full overflow-x-hidden">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Biblioteca de Conhecimento</h1>
          <p className="text-sm text-muted-foreground">
            Organização isolada por permissões, classificação da informação e quarentena antivírus.
          </p>
        </div>
        <Button variant={showTrash ? 'default' : 'outline'} onClick={() => setShowTrash(!showTrash)}>
          <Trash2 className="h-4 w-4 mr-2" />
          {showTrash ? 'Ver Ativos' : 'Lixeira (30 dias)'}
        </Button>
      </div>

      {statusMsg && (
        <div className="rounded-md border px-4 py-2 text-sm bg-muted/40" data-testid="library-status">
          {statusMsg}
        </div>
      )}

      <div className="grid gap-6 md:grid-cols-3">
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Library className="h-4 w-4" /> Bibliotecas Autorizadas
            </CardTitle>
            <CardDescription>Selecione ou crie uma biblioteca</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={handleCreateLibrary} className="flex gap-2">
              <Input
                className="min-w-0 flex-1"
                placeholder="Nova biblioteca..."
                value={newLibName}
                onChange={(e) => setNewLibName(e.target.value)}
              />
              <Button type="submit" size="sm" aria-label="Criar biblioteca">
                <FolderPlus className="h-4 w-4" />
              </Button>
            </form>
            <div className="space-y-2">
              {libraries.map((lib) => (
                <button
                  key={lib.id}
                  onClick={() => setSelectedLibrary(lib.id)}
                  className={`w-full text-left rounded-md border p-2.5 text-sm transition ${
                    selectedLibrary === lib.id ? 'border-primary bg-primary/5 font-medium' : ''
                  }`}
                >
                  <div className="flex justify-between">
                    <span>{lib.name}</span>
                    <span className="text-xs text-muted-foreground uppercase">{lib.classification}</span>
                  </div>
                </button>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card className="md:col-span-2 min-w-0">
          <CardHeader className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle className="text-base">
                {showTrash ? 'Itens na Lixeira' : 'Documentos'}
              </CardTitle>
              <CardDescription>Caminhos físicos opacos com verificação SHA-256</CardDescription>
            </div>
            {selectedLibrary && !showTrash && (
              <label className="inline-flex cursor-pointer items-center rounded-md bg-primary px-3 py-2 text-xs font-medium text-primary-foreground">
                <Upload className="h-4 w-4 mr-2" />
                Enviar arquivo
                <input type="file" className="hidden" onChange={handleUpload} />
              </label>
            )}
          </CardHeader>
          <CardContent className="space-y-2">
            {documents.length === 0 && (
              <p className="text-sm text-muted-foreground">Nenhum documento neste escopo.</p>
            )}
            {documents.map((doc) => (
              <div
                key={doc.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-md border p-3 text-sm"
              >
                <div>
                  <div className="font-medium">{doc.title}</div>
                  <div className="text-xs text-muted-foreground flex items-center gap-2">
                    <span>.{doc.format}</span>
                    <span>•</span>
                    <span>Estado: {doc.status}</span>
                    <span>•</span>
                    <span className="inline-flex items-center gap-1">
                      <Shield className="h-3 w-3" /> {doc.effective_classification || 'internal'}
                    </span>
                  </div>
                </div>
                <div className="flex gap-2">
                  {showTrash ? (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={async () => {
                        await apiClient.post(`/v1/documents/${encodeURIComponent(doc.id)}/restore`)
                        await loadDocuments(selectedLibrary, showTrash)
                      }}
                    >
                      Restaurar
                    </Button>
                  ) : (
                    <>
                      <Button size="sm" variant="outline" onClick={() => void handleDownload(doc)}>
                        <Download className="h-3.5 w-3.5 mr-1" /> Download
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={async () => {
                          await apiClient.delete(`/v1/documents/${encodeURIComponent(doc.id)}`)
                          await loadDocuments(selectedLibrary, showTrash)
                        }}
                      >
                        Mover para Lixeira
                      </Button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {selectedLibrary && (
        <div className="grid gap-6 md:grid-cols-2">
          <Card className="min-w-0">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <Search className="h-4 w-4" /> Pesquisa Híbrida & Semântica
              </CardTitle>
              <CardDescription>Pré-filtrada no backend exclusivamente nos documentos autorizados</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <form onSubmit={handleSearch} className="flex gap-2">
                <Input
                  placeholder="Pesquisar na biblioteca selecionada..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
                <Button type="submit" disabled={searching}>
                  {searching ? 'Buscando...' : 'Pesquisar'}
                </Button>
              </form>
              <div className="space-y-2 max-h-64 overflow-y-auto">
                {searchHits.map((hit) => (
                  <div key={hit.chunk_id} className="rounded-md border p-2.5 text-xs space-y-1">
                    <div className="font-semibold flex justify-between">
                      <span>{hit.document_title}</span>
                      <span className="uppercase text-muted-foreground">{hit.classification}</span>
                    </div>
                    <p className="text-muted-foreground line-clamp-3">{hit.content}</p>
                    <div className="text-[11px] text-primary">Ref: [{hit.chunk_id}]</div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card className="min-w-0">
            <CardHeader className="flex flex-row items-center justify-between gap-2">
              <div>
                <CardTitle className="flex items-center gap-2 text-base">
                  <MessageSquare className="h-4 w-4" /> Chat IA com Streaming SSE
                </CardTitle>
                <CardDescription>Sessões persistidas no SurrealDB com citações verificáveis</CardDescription>
              </div>
              {sessions.length > 0 && (
                <select
                  aria-label="Sessão de chat"
                  className="rounded-md border px-2 py-1 text-xs bg-background"
                  value={activeSessionId}
                  onChange={(e) => setActiveSessionId(e.target.value)}
                >
                  {sessions.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.title}
                    </option>
                  ))}
                </select>
              )}
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="space-y-2 max-h-64 overflow-y-auto border rounded-md p-2.5 bg-muted/20">
                {chatMessages.map((msg) => (
                  <div key={msg.id} className="text-xs space-y-1">
                    <div className="font-semibold">{msg.role === 'user' ? 'Você' : 'BucketOWS IA'}</div>
                    <div className="whitespace-pre-wrap">{msg.content}</div>
                  </div>
                ))}
                {isStreaming && (
                  <div className="text-xs space-y-1">
                    <div className="font-semibold text-primary">BucketOWS IA (streaming...)</div>
                    <div className="whitespace-pre-wrap">{streamingAnswer || 'Processando...'}</div>
                  </div>
                )}
              </div>
              <form onSubmit={handleAskStream} className="flex gap-2">
                <Input
                  placeholder="Pergunte sobre os documentos autorizados..."
                  value={chatQuestion}
                  onChange={(e) => setChatQuestion(e.target.value)}
                  disabled={isStreaming}
                />
                {isStreaming ? (
                  <Button
                    type="button"
                    variant="destructive"
                    onClick={() => abortRef.current?.abort()}
                  >
                    <Square className="h-3.5 w-3.5 mr-1" /> Cancelar
                  </Button>
                ) : (
                  <Button type="submit">Enviar</Button>
                )}
              </form>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  )
}

'use client'

import { useEffect, useRef, useState } from 'react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import apiClient from '@/lib/api/client'
import { getApiUrl } from '@/lib/config'
import { getCsrfToken } from '@/lib/auth-token'
import { Download, FolderPlus, Library, MessageSquare, Search, Shield, Square, Trash2, Upload } from 'lucide-react'
import { UploadProgressPanel, type LibraryUploadState } from '@/components/library/UploadProgressPanel'
import {
  describeUploadError,
  formatBytes,
  uploadDocumentStreaming,
  type UploadApiResponse,
  type UploadStage,
} from '@/lib/upload-client'
import {
  DEFAULT_MAX_UPLOAD_SIZE_MB,
  MAX_MAX_UPLOAD_SIZE_MB,
  MIN_MAX_UPLOAD_SIZE_MB,
} from '@/lib/upload-limits'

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
  quarantine_reason?: string | null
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
  const [librariesLoaded, setLibrariesLoaded] = useState(false)
  const [selectedLibrary, setSelectedLibrary] = useState<string>('')
  const [documents, setDocuments] = useState<DocumentItem[]>([])
  const [newLibName, setNewLibName] = useState('')
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [showTrash, setShowTrash] = useState(false)
  const [maxUploadMb, setMaxUploadMb] = useState<number>(DEFAULT_MAX_UPLOAD_SIZE_MB)
  const [uploadState, setUploadState] = useState<LibraryUploadState | null>(null)
  const uploadAbortRef = useRef<AbortController | null>(null)
  const uploadIdRef = useRef(0)
  const uploadTimersRef = useRef<Array<ReturnType<typeof setTimeout>>>([])

  // Pesquisa Semântica / Híbrida (API v1)
  const [searchQuery, setSearchQuery] = useState('')
  const [searchHits, setSearchHits] = useState<SearchHitItem[]>([])
  const [searching, setSearching] = useState(false)
  const searchRequestIdRef = useRef(0)

  // Chat RAG com Streaming SSE real (API v1)
  const [sessions, setSessions] = useState<ChatSessionItem[]>([])
  const [activeSessionId, setActiveSessionId] = useState<string>('')
  const [chatMessages, setChatMessages] = useState<ChatMsgItem[]>([])
  const [chatQuestion, setChatQuestion] = useState('')
  const [streamingAnswer, setStreamingAnswer] = useState('')
  const [isStreaming, setIsStreaming] = useState(false)
  const abortRef = useRef<AbortController | null>(null)
  const activeSessionRef = useRef<string>('')
  const inFlightSendRef = useRef(false)

  const loadLibraries = async () => {
    setLibrariesLoaded(false)
    const resp = await apiClient.get<LibraryItem[]>('/v1/libraries')
    setLibraries(resp.data)
    if (!selectedLibrary && resp.data.length > 0) {
      setSelectedLibrary(resp.data[0].id)
    }
    setLibrariesLoaded(true)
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
    } catch {
      // Silencioso caso usuário não possua permissão de chat
    }
  }

  const loadMessages = async (sessionId: string) => {
    if (!sessionId) {
      setChatMessages([])
      return
    }
    try {
      const resp = await apiClient.get<ChatMsgItem[]>(`/v1/chats/${encodeURIComponent(sessionId)}/messages`)
      if (activeSessionRef.current !== sessionId) return
      setChatMessages(resp.data)
    } catch {
      if (activeSessionRef.current !== sessionId) return
      setChatMessages([])
    }
  }

  useEffect(() => {
    void loadLibraries().catch(() => setStatusMsg('Erro ao carregar bibliotecas.'))
    void loadSessions()
    fetch('/config', { cache: 'no-store' })
      .then((resp) => (resp.ok ? resp.json() : null))
      .then((data) => {
        const value = Number(data?.maxUploadMb)
        if (
          Number.isFinite(value) &&
          value >= MIN_MAX_UPLOAD_SIZE_MB &&
          value <= MAX_MAX_UPLOAD_SIZE_MB
        ) {
          setMaxUploadMb(value)
        }
      })
      .catch(() => {
        // mantém o padrão canônico de 2000 MiB se o endpoint de configuração falhar
      })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    return () => {
      uploadIdRef.current += 1
      uploadAbortRef.current?.abort()
      uploadTimersRef.current.forEach((timer) => clearTimeout(timer))
      uploadTimersRef.current = []
    }
  }, [])

  useEffect(() => {
    // Ao mudar de biblioteca: invalida pesquisa e chat anteriores para evitar vazamento visual de outro escopo
    searchRequestIdRef.current += 1
    setSearchHits([])
    setSearching(false)
    abortRef.current?.abort()
    setStreamingAnswer('')
    if (selectedLibrary) {
      void loadDocuments(selectedLibrary, showTrash).catch(() =>
        setStatusMsg('Erro ao carregar documentos.')
      )
    }
  }, [selectedLibrary, showTrash])

  const librarySessions = sessions.filter(
    (s) => !selectedLibrary || (Array.isArray(s.scope_library_ids) && s.scope_library_ids.includes(selectedLibrary))
  )

  useEffect(() => {
    if (!selectedLibrary) return
    const currentStillCompatible = librarySessions.some((s) => s.id === activeSessionId)
    if (!currentStillCompatible) {
      const nextId = librarySessions[0]?.id || ''
      activeSessionRef.current = nextId
      setActiveSessionId(nextId)
      if (!nextId) {
        setChatMessages([])
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedLibrary, sessions])

  useEffect(() => {
    activeSessionRef.current = activeSessionId
    setStreamingAnswer('')
    if (activeSessionId) {
      void loadMessages(activeSessionId)
    } else {
      setChatMessages([])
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

  const clearUploadTimers = () => {
    uploadTimersRef.current.forEach((timer) => clearTimeout(timer))
    uploadTimersRef.current = []
  }

  const schedulePostUploadStages = (uploadId: number) => {
    clearUploadTimers()
    uploadTimersRef.current.push(
      setTimeout(() => {
        if (uploadIdRef.current !== uploadId) return
        setUploadState((prev) =>
          prev && prev.stage === 'integrity' ? { ...prev, stage: 'quarantine' } : prev
        )
      }, 250)
    )
    uploadTimersRef.current.push(
      setTimeout(() => {
        if (uploadIdRef.current !== uploadId) return
        setUploadState((prev) =>
          prev && (prev.stage === 'quarantine' || prev.stage === 'integrity')
            ? { ...prev, stage: 'antivirus' }
            : prev
        )
      }, 900)
    )
  }

  const updateUploadStage = (uploadId: number, stage: UploadStage, message?: string) => {
    if (uploadIdRef.current !== uploadId) return
    setUploadState((prev) =>
      prev
        ? {
            ...prev,
            stage,
            message: message ?? prev.message,
            percent: stage === 'completed' || stage === 'approved' ? 100 : prev.percent,
          }
        : prev
    )
  }

  const watchDocumentProcessing = async (
    uploadId: number,
    libraryId: string,
    docId: string | undefined,
    response: UploadApiResponse
  ) => {
    if (!docId) {
      const message = 'Upload aprovado, mas o documento não foi retornado pela API.'
      updateUploadStage(uploadId, 'failed', message)
      setStatusMsg(message)
      return
    }
    let status = response.document?.status || 'queued'
    if (status === 'ready') {
      updateUploadStage(uploadId, 'completed', 'Documento aprovado e pronto para pesquisa.')
      setStatusMsg('Upload processado (approved): documento pronto e indexado.')
      return
    }
    updateUploadStage(uploadId, 'awaiting_processing', 'Upload aprovado; aguardando processamento na fila.')
    for (let attempt = 0; attempt < 1800; attempt += 1) {
      if (uploadIdRef.current !== uploadId) return
      try {
        const docsResp = await apiClient.get<DocumentItem[]>('/v1/documents', {
          params: { library_id: libraryId, include_trashed: false },
        })
        const found = docsResp.data.find((item) => item.id === docId)
        if (found) {
          status = found.status
          if (status === 'processing') {
            updateUploadStage(uploadId, 'processing', 'Documento em processamento (extração/indexação).')
          } else if (status === 'ready') {
            updateUploadStage(uploadId, 'completed', 'Documento processado e indexado com sucesso.')
            setStatusMsg('Upload processado (approved): documento pronto e indexado.')
            await loadDocuments(libraryId, showTrash)
            return
          } else if (status === 'failed') {
            const reason = found.quarantine_reason || 'falha no processamento'
            updateUploadStage(uploadId, 'failed', `Falha no processamento: ${reason}`)
            setStatusMsg(`Falha no processamento do documento: ${reason}`)
            await loadDocuments(libraryId, showTrash)
            return
          } else if (status === 'quarantined') {
            const reason = found.quarantine_reason || found.quarantine_status || 'quarentena'
            updateUploadStage(uploadId, 'rejected', `Documento retido em quarentena: ${reason}`)
            setStatusMsg(`Upload retido em quarentena: ${reason}`)
            await loadDocuments(libraryId, showTrash)
            return
          } else if (status === 'queued') {
            updateUploadStage(uploadId, 'awaiting_processing', 'Aguardando processamento na fila.')
          }
        }
      } catch {
        // falha transitória de rede durante polling; tenta novamente
      }
      await new Promise((resolve) => setTimeout(resolve, 2000))
    }
    updateUploadStage(
      uploadId,
      'failed',
      'Tempo limite aguardando o processamento do documento; consulte a lista novamente.'
    )
  }

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file || !selectedLibrary) return
    clearUploadTimers()
    uploadAbortRef.current?.abort()
    const uploadId = uploadIdRef.current + 1
    uploadIdRef.current = uploadId

    const maxBytes = maxUploadMb * 1024 * 1024
    if (file.size <= 0) {
      const message = 'Arquivo vazio não pode ser enviado.'
      setUploadState({
        fileName: file.name,
        fileSize: file.size,
        stage: 'rejected',
        loadedBytes: 0,
        percent: 0,
        speedBytesPerSecond: 0,
        etaSeconds: 0,
        message,
      })
      setStatusMsg(message)
      return
    }
    if (file.size > maxBytes) {
      const message = `Arquivo rejeitado antes do envio: excede o limite máximo permitido de ${maxUploadMb} MiB (${formatBytes(maxBytes)}). Tamanho selecionado: ${formatBytes(file.size)}.`
      setUploadState({
        fileName: file.name,
        fileSize: file.size,
        stage: 'rejected',
        loadedBytes: 0,
        percent: 0,
        speedBytesPerSecond: 0,
        etaSeconds: 0,
        message,
      })
      setStatusMsg(message)
      return
    }

    const controller = new AbortController()
    uploadAbortRef.current = controller
    const initialState: LibraryUploadState = {
      fileName: file.name,
      fileSize: file.size,
      stage: 'sending',
      loadedBytes: 0,
      percent: 0,
      speedBytesPerSecond: 0,
      etaSeconds: null,
    }
    setUploadState(initialState)
    setStatusMsg(`Enviando ${file.name} (${formatBytes(file.size)})...`)
    let postUploadScheduled = false

    try {
      const apiUrl = await getApiUrl()
      const response = await uploadDocumentStreaming({
        apiBaseUrl: apiUrl,
        file,
        libraryId: selectedLibrary,
        csrfToken: getCsrfToken() ?? undefined,
        signal: controller.signal,
        onProgress: (snapshot) => {
          if (uploadIdRef.current !== uploadId) return
          setUploadState((prev) => {
            if (!prev) return prev
            const nextStage: UploadStage =
              prev.stage === 'integrity' || prev.stage === 'quarantine' || prev.stage === 'antivirus'
                ? prev.stage
                : snapshot.stage
            return {
              ...prev,
              stage: nextStage,
              loadedBytes: snapshot.loadedBytes,
              percent: snapshot.percent,
              speedBytesPerSecond: snapshot.speedBytesPerSecond,
              etaSeconds: snapshot.etaSeconds,
            }
          })
          if (snapshot.stage === 'integrity' && !postUploadScheduled) {
            postUploadScheduled = true
            schedulePostUploadStages(uploadId)
          }
        },
      })
      if (uploadIdRef.current !== uploadId) return
      clearUploadTimers()
      const quarantineStatus = response.quarantine?.status || 'unknown'
      const reason = response.quarantine?.reason || ''
      const engine = response.quarantine?.engine
      const sha256 = response.upload?.sha256
      setUploadState((prev) =>
        prev
          ? { ...prev, loadedBytes: prev.fileSize, percent: 100, etaSeconds: 0, sha256 }
          : prev
      )

      if (quarantineStatus === 'approved') {
        const approvedMessage = `Upload processado (approved): ${reason || 'arquivo verificado e aprovado.'}`
        setUploadState((prev) =>
          prev
            ? {
                ...prev,
                stage: 'approved',
                message: approvedMessage,
                reason,
                percent: 100,
                etaSeconds: 0,
              }
            : prev
        )
        setStatusMsg(
          `Upload processado (approved${engine ? `/${engine}` : ''}): ${reason || 'arquivo aprovado'}`
        )
        await loadDocuments(selectedLibrary, showTrash)
        if (response.job) {
          void watchDocumentProcessing(uploadId, selectedLibrary, response.document?.id, response)
        } else if (response.document?.status === 'ready') {
          updateUploadStage(uploadId, 'completed', 'Documento processado e indexado com sucesso.')
        } else {
          updateUploadStage(uploadId, 'awaiting_processing', 'Documento aprovado e enfileirado para processamento.')
        }
        return
      }

      if (quarantineStatus === 'suspicious') {
        const message = `Arquivo rejeitado pelo antivírus: ${reason || 'ameaça detectada.'}`
        setUploadState((prev) =>
          prev ? { ...prev, stage: 'rejected', message, reason } : prev
        )
        setStatusMsg(message)
        await loadDocuments(selectedLibrary, showTrash)
        return
      }

      if (quarantineStatus === 'awaiting_analysis') {
        const message = `Arquivo mantido em quarentena: análise antivírus indisponível ou incompleta. ${reason}`
        setUploadState((prev) =>
          prev ? { ...prev, stage: 'quarantine', message, reason } : prev
        )
        setStatusMsg(message)
        await loadDocuments(selectedLibrary, showTrash)
        return
      }

      const message = `Arquivo rejeitado pela quarentena (${quarantineStatus}): ${reason || 'validação não aprovada.'}`
      setUploadState((prev) =>
        prev ? { ...prev, stage: 'rejected', message, reason } : prev
      )
      setStatusMsg(message)
      await loadDocuments(selectedLibrary, showTrash)
    } catch (error) {
      if (uploadIdRef.current !== uploadId) return
      clearUploadTimers()
      const message = describeUploadError(error, maxUploadMb)
      const aborted = error instanceof Error && error.name === 'UploadRequestError' && (error as { code?: string }).code === 'abort'
      const stage: UploadStage = aborted
        ? 'cancelled'
        : error instanceof Error && (error as { status?: number }).status === 413
          ? 'rejected'
          : error instanceof Error && ((error as { status?: number }).status === 415 || (error as { status?: number }).status === 422)
            ? 'rejected'
            : 'failed'
      setUploadState((prev) =>
        prev
          ? {
              ...prev,
              stage,
              message,
              etaSeconds: null,
              speedBytesPerSecond: 0,
            }
          : prev
      )
      setStatusMsg(message)
    } finally {
      if (uploadAbortRef.current === controller) {
        uploadAbortRef.current = null
      }
    }
  }

  const handleCancelUpload = () => {
    uploadAbortRef.current?.abort()
    clearUploadTimers()
    setStatusMsg('Upload cancelado pelo usuário.')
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
    const reqId = ++searchRequestIdRef.current
    setSearching(true)
    try {
      const resp = await apiClient.post<{ hits: SearchHitItem[] }>('/v1/search', {
        query: searchQuery.trim(),
        library_ids: [selectedLibrary],
        limit: 10,
      })
      if (reqId !== searchRequestIdRef.current) return
      setSearchHits(resp.data.hits || [])
    } catch {
      if (reqId !== searchRequestIdRef.current) return
      setStatusMsg('Erro ao executar pesquisa semântica.')
    } finally {
      if (reqId === searchRequestIdRef.current) {
        setSearching(false)
      }
    }
  }

  const handleCreateSession = async () => {
    if (!selectedLibrary || inFlightSendRef.current || isStreaming) return
    try {
      const libName = libraries.find((l) => l.id === selectedLibrary)?.name || 'Biblioteca'
      const sessResp = await apiClient.post<ChatSessionItem>('/v1/chats', {
        title: `Conversa — ${libName}`.slice(0, 80),
        library_ids: [selectedLibrary],
        mode: 'library_only',
      })
      abortRef.current?.abort()
      setStreamingAnswer('')
      setChatMessages([])
      setSessions((prev) => [sessResp.data, ...prev])
      activeSessionRef.current = sessResp.data.id
      setActiveSessionId(sessResp.data.id)
    } catch {
      setStatusMsg('Não foi possível criar uma nova conversa para esta biblioteca.')
    }
  }

  const handleAskStream = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!chatQuestion.trim() || !selectedLibrary || inFlightSendRef.current || isStreaming) return

    inFlightSendRef.current = true
    setIsStreaming(true)
    setStreamingAnswer('')
    const questionText = chatQuestion.trim()
    const controller = new AbortController()
    abortRef.current = controller

    try {
      let sid = activeSessionId
      const sidCompatible = librarySessions.some((s) => s.id === sid)
      if (!sid || !sidCompatible) {
        const sessResp = await apiClient.post<ChatSessionItem>(
          '/v1/chats',
          {
            title: `Consulta (${questionText.slice(0, 40)})`,
            library_ids: [selectedLibrary],
            mode: 'library_only',
          },
          { signal: controller.signal },
        )
        sid = sessResp.data.id
        activeSessionRef.current = sid
        setActiveSessionId(sid)
        setSessions((prev) => [sessResp.data, ...prev])
      }

      setChatQuestion('')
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
        setChatQuestion((prev) => prev || questionText)
        return
      }
      const reader = resp.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''
      let acc = ''
      let doneReceived = false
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
            if (activeSessionRef.current === sid) {
              setStreamingAnswer(acc)
            }
          } else if (evt.type === 'error') {
            setStatusMsg(evt.detail || 'Erro durante geração.')
          } else if (evt.type === 'done') {
            doneReceived = true
            await loadMessages(sid)
            if (activeSessionRef.current === sid) {
              setStreamingAnswer('')
            }
          }
        }
      }
      if (!doneReceived) {
        setStatusMsg('Conexão SSE encerrada antes da confirmação do servidor.')
      }
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') {
        setStatusMsg('Streaming cancelado pelo usuário.')
      } else {
        setChatQuestion((prev) => prev || questionText)
        setStatusMsg('Falha na conexão de streaming SSE.')
      }
    } finally {
      inFlightSendRef.current = false
      setIsStreaming(false)
      if (abortRef.current === controller) {
        abortRef.current = null
      }
    }
  }

  return (
    <div
      className="p-4 sm:p-6 space-y-6 max-w-full overflow-x-hidden"
      data-libraries-loaded={librariesLoaded ? 'true' : 'false'}
    >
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

      <UploadProgressPanel
        state={uploadState}
        maxUploadMb={maxUploadMb}
        onCancel={handleCancelUpload}
      />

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
              <div className="flex items-center gap-2">
                {librarySessions.length > 0 && (
                  <select
                    aria-label="Sessão de chat"
                    className="rounded-md border px-2 py-1 text-xs bg-background"
                    value={activeSessionId}
                    onChange={(e) => {
                      const nextSid = e.target.value
                      abortRef.current?.abort()
                      setStreamingAnswer('')
                      activeSessionRef.current = nextSid
                      setActiveSessionId(nextSid)
                    }}
                  >
                    {librarySessions.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.title}
                      </option>
                    ))}
                  </select>
                )}
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={isStreaming}
                  onClick={() => void handleCreateSession()}
                >
                  Nova conversa
                </Button>
              </div>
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

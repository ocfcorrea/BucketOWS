'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import apiClient from '@/lib/api/client'
import { getApiUrl } from '@/lib/config'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import { getApiErrorMessage } from '@/lib/utils/error-handler'
import { Captions, Download, Search } from 'lucide-react'

interface LibraryItem {
  id: string
  name: string
}

interface DocumentItem {
  id: string
  library_id: string
  title: string
  original_filename?: string
  format: string
  status: string
  quarantine_status: string
  size_bytes?: number
  created_at?: string
  updated_at?: string
}

interface Segment {
  id?: string
  segment_index: number
  start_ms: number
  end_ms: number
  text: string
}

const MEDIA_FORMATS = new Set(['mp3', 'wav', 'ogg', 'flac', 'aac', 'm4a', 'mp4', 'mkv', 'webm', 'avi', 'mov'])
const VIDEO_FORMATS = new Set(['mp4', 'webm', 'mov', 'mkv', 'avi'])

function formatMs(ms: number): string {
  const sec = Math.max(0, Math.floor(ms / 1000))
  const h = String(Math.floor(sec / 3600)).padStart(2, '0')
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, '0')
  const s = String(sec % 60).padStart(2, '0')
  return `${h}:${m}:${s}`
}

export default function TranscriptsPage() {
  const [documents, setDocuments] = useState<DocumentItem[]>([])
  const [libraries, setLibraries] = useState<LibraryItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [selectedDocId, setSelectedDocId] = useState('')
  const [segments, setSegments] = useState<Segment[]>([])
  const [language, setLanguage] = useState('')
  const [transcriptLoading, setTranscriptLoading] = useState(false)
  const [transcriptError, setTranscriptError] = useState<string | null>(null)
  const [segmentQuery, setSegmentQuery] = useState('')
  const [currentMs, setCurrentMs] = useState(0)
  const [mediaUrl, setMediaUrl] = useState<string | null>(null)
  const [mediaError, setMediaError] = useState<string | null>(null)
  const [editingDocId, setEditingDocId] = useState<string | null>(null)
  const [draftSegments, setDraftSegments] = useState<Segment[]>([])
  const [saving, setSaving] = useState(false)
  const [extractedText, setExtractedText] = useState<{ documentId: string; text: string } | null>(null)
  const [extractedLoading, setExtractedLoading] = useState(false)

  const audioRef = useRef<HTMLAudioElement | null>(null)
  const videoRef = useRef<HTMLVideoElement | null>(null)
  // Controle de concorrência do visualizador (DEF-013/014)
  const requestSeqRef = useRef(0)
  const abortRef = useRef<AbortController | null>(null)
  const streamingUrlRef = useRef<string | null>(null)
  const selectedDocIdRef = useRef('')

  const loadDocuments = useCallback(async () => {
    setError(null)
    try {
      const [docsResp, libsResp] = await Promise.all([
        apiClient.get<DocumentItem[]>('/v1/documents'),
        apiClient.get<LibraryItem[]>('/v1/libraries'),
      ])
      setDocuments(docsResp.data)
      setLibraries(libsResp.data)
    } catch (err) {
      setError(getApiErrorMessage(err, (k) => k, 'Falha ao carregar documentos de mídia.'))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadDocuments()
    const timer = setInterval(() => void loadDocuments(), 10_000)
    return () => clearInterval(timer)
  }, [loadDocuments])

  useEffect(() => {
    return () => {
      abortRef.current?.abort()
    }
  }, [])

  const mediaDocuments = useMemo(() => {
    const q = query.trim().toLowerCase()
    return documents
      .filter((doc) => MEDIA_FORMATS.has((doc.format || '').toLowerCase()))
      .filter((doc) => !statusFilter || doc.status === statusFilter)
      .filter((doc) => {
        if (!q) return true
        return `${doc.title} ${doc.original_filename || ''} ${doc.format}`.toLowerCase().includes(q)
      })
  }, [documents, query, statusFilter])

  const selectedDoc = documents.find((d) => d.id === selectedDocId) || null
  const libraryName = (id: string) => libraries.find((l) => l.id === id)?.name || 'Biblioteca'

  const buildStreamUrl = useCallback(async (documentId: string): Promise<string> => {
    const apiUrl = await getApiUrl()
    const base = apiUrl.replace(/\/+$/, '')
    return `${base}/api/v1/documents/${encodeURIComponent(documentId)}/stream`
  }, [])

  const loadTranscript = useCallback(async (documentId: string) => {
    // Cancela qualquer requisição anterior em voo (troca rápida de documentos)
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    const seq = ++requestSeqRef.current
    selectedDocIdRef.current = documentId

    setSelectedDocId(documentId)
    setSegments([])
    setTranscriptError(null)
    setEditingDocId(null)
    setDraftSegments([])
    setSegmentQuery('')
    setCurrentMs(0)
    setMediaError(null)
    setMediaUrl(null)
    streamingUrlRef.current = null
    setExtractedText(null)

    if (!documentId) {
      setTranscriptLoading(false)
      return
    }
    setTranscriptLoading(true)
    setExtractedLoading(true)

    // 1) Transcrição (se houver)
    try {
      const resp = await apiClient.get(`/v1/transcripts/${encodeURIComponent(documentId)}`, {
        signal: controller.signal,
      })
      if (seq !== requestSeqRef.current || selectedDocIdRef.current !== documentId) return
      setSegments(resp.data?.transcript?.segments || [])
      setLanguage(resp.data?.transcript?.language || 'pt')
    } catch (err) {
      if (seq !== requestSeqRef.current) return
      const status = (err as { response?: { status?: number } })?.response?.status
      if (status !== 404) {
        setTranscriptError(getApiErrorMessage(err, (k) => k, 'Transcrição não encontrada ou acesso negado.'))
      }
    } finally {
      if (seq === requestSeqRef.current) setTranscriptLoading(false)
    }

    // 2) Conteúdo extraído (fallback de pré-visualização segura)
    try {
      const contentResp = await apiClient.get(
        `/v1/documents/${encodeURIComponent(documentId)}/content`,
        { params: { limit: 200 }, signal: controller.signal },
      )
      if (seq !== requestSeqRef.current || selectedDocIdRef.current !== documentId) return
      const chunks = contentResp.data?.chunks || []
      setExtractedText({
        documentId,
        text: chunks.map((c: { content?: string }) => c?.content || '').filter(Boolean).join('\n\n'),
      })
    } catch {
      if (seq === requestSeqRef.current) setExtractedText({ documentId, text: '' })
    } finally {
      if (seq === requestSeqRef.current) setExtractedLoading(false)
    }

    // 3) Mídia por streaming HTTP Range (o player faz requisições Range diretamente;
    // nada é baixado integralmente para Blob/memória no navegador).
    try {
      const url = await buildStreamUrl(documentId)
      if (seq !== requestSeqRef.current || selectedDocIdRef.current !== documentId) return
      streamingUrlRef.current = url
      setMediaUrl(url)
    } catch (err) {
      if (seq === requestSeqRef.current) {
        setMediaError(getApiErrorMessage(err, (k) => k, 'Reprodução indisponível para este documento.'))
      }
    }
  }, [buildStreamUrl])

  useEffect(() => {
    return () => {
      abortRef.current?.abort()
    }
  }, [])

  const exportFormat = async (fmt: 'txt' | 'md' | 'srt' | 'vtt') => {
    if (!selectedDocId) return
    try {
      const resp = await apiClient.get(
        `/v1/transcripts/${encodeURIComponent(selectedDocId)}/export`,
        { params: { fmt }, responseType: 'blob' },
      )
      const url = URL.createObjectURL(resp.data)
      const a = document.createElement('a')
      a.href = url
      const baseName = (selectedDoc?.original_filename || selectedDoc?.title || 'transcricao')
        .replace(/\.[^./\\]+$/, '')
        .replace(/[^a-zA-Z0-9._-]+/g, '_')
      a.download = `${baseName || 'transcricao'}.${fmt}`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      setTranscriptError(getApiErrorMessage(err, (k) => k, 'Falha ao exportar transcrição.'))
    }
  }

  const startEditing = () => {
    if (!selectedDocId) return
    setDraftSegments(segments.map((s) => ({ ...s })))
    setEditingDocId(selectedDocId)
  }

  const saveEditing = async () => {
    // Só permite salvar se a edição pertencer ao documento atualmente selecionado.
    if (!editingDocId || editingDocId !== selectedDocId || saving) return
    setSaving(true)
    setTranscriptError(null)
    try {
      const payload = draftSegments.map((seg, idx) => ({
        segment_index: idx,
        start_ms: Math.max(0, Number(seg.start_ms)),
        end_ms: Math.max(Number(seg.start_ms), Number(seg.end_ms)),
        text: seg.text,
      }))
      const resp = await apiClient.put(`/v1/transcripts/${encodeURIComponent(editingDocId)}`, {
        language: language || 'pt',
        segments: payload,
      })
      if (editingDocId !== selectedDocIdRef.current) return
      setSegments(resp.data?.transcript?.segments || [])
      setEditingDocId(null)
    } catch (err) {
      setTranscriptError(getApiErrorMessage(err, (k) => k, 'Falha ao salvar transcrição.'))
    } finally {
      setSaving(false)
    }
  }

  const seekTo = (ms: number) => {
    const media = videoRef.current || audioRef.current
    if (media) {
      media.currentTime = ms / 1000
      void media.play().catch(() => undefined)
    }
    setCurrentMs(ms)
  }

  const segmentMatches = useMemo(() => {
    const q = segmentQuery.trim().toLowerCase()
    if (!q) return segments
    return segments.filter((s) => s.text.toLowerCase().includes(q))
  }, [segments, segmentQuery])

  const activeSegmentIndex = useMemo(() => {
    return segments.findIndex((s) => currentMs >= s.start_ms && currentMs <= s.end_ms)
  }, [segments, currentMs])

  const isEditingSelected = editingDocId !== null && editingDocId === selectedDocId
  const extractedForSelected = extractedText && extractedText.documentId === selectedDocId ? extractedText.text : ''

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="transcripts-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
          <Captions className="h-6 w-6" /> Transcrições de Áudio e Vídeo
        </h1>
        <p className="text-sm text-muted-foreground">
          Localize transcrições pela biblioteca, acompanhe o processamento, reproduza mídia em streaming (HTTP Range) e exporte SRT/VTT/MD/TXT.
        </p>
      </div>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base">Documentos de mídia</CardTitle>
            <CardDescription>{loading ? 'Carregando...' : `${mediaDocuments.length} mídia(s) autorizada(s)`}</CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <Input
              className="max-w-xs"
              placeholder="Pesquisar mídia..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Pesquisar mídia"
            />
            <select
              className="rounded-md border bg-background px-2 py-2 text-sm"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filtrar status"
            >
              <option value="">Todos os status</option>
              <option value="queued">queued</option>
              <option value="processing">processing</option>
              <option value="ready">ready</option>
              <option value="failed">failed</option>
              <option value="quarantined">quarantined</option>
            </select>
          </div>
        </CardHeader>
        <CardContent className="space-y-2">
          {error && <p className="text-sm text-destructive">{error}</p>}
          {!loading && mediaDocuments.length === 0 && (
            <p className="text-sm text-muted-foreground">Nenhum documento de áudio/vídeo encontrado.</p>
          )}
          {mediaDocuments.map((doc) => (
            <button
              key={doc.id}
              type="button"
              onClick={() => void loadTranscript(doc.id)}
              className={`block w-full rounded-md border p-3 text-left text-sm hover:bg-muted ${
                selectedDocId === doc.id ? 'ring-2 ring-primary' : ''
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">{doc.title}</span>
                <div className="flex gap-1.5">
                  <Badge variant="outline">{doc.format}</Badge>
                  <Badge variant={doc.status === 'ready' ? 'default' : doc.status === 'failed' ? 'destructive' : 'secondary'}>
                    {doc.status}
                  </Badge>
                </div>
              </div>
              <div className="text-xs text-muted-foreground mt-1">
                {libraryName(doc.library_id)} · {doc.original_filename || doc.title}
              </div>
            </button>
          ))}
        </CardContent>
      </Card>

      {selectedDoc && (
        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="text-base">{selectedDoc.title}</CardTitle>
              <CardDescription>
                Idioma: {language || '—'} · Estado: {selectedDoc.status}
              </CardDescription>
            </div>
            <div className="flex flex-wrap gap-2">
              {(['txt', 'md', 'srt', 'vtt'] as const).map((fmt) => (
                <Button key={fmt} type="button" size="sm" variant="outline" onClick={() => void exportFormat(fmt)}>
                  <Download className="h-3 w-3 mr-1" /> {fmt.toUpperCase()}
                </Button>
              ))}
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            {transcriptLoading && <p className="text-sm text-muted-foreground">Carregando transcrição...</p>}
            {transcriptError && <p className="text-sm text-destructive" role="alert">{transcriptError}</p>}
            {mediaError && <p className="text-xs text-muted-foreground">{mediaError}</p>}

            {mediaUrl && VIDEO_FORMATS.has((selectedDoc.format || '').toLowerCase()) ? (
              <video
                key={`video-${selectedDocId}`}
                ref={videoRef}
                src={mediaUrl}
                controls
                preload="metadata"
                className="w-full max-h-80 rounded bg-black"
                onTimeUpdate={(e) => setCurrentMs(Math.round(e.currentTarget.currentTime * 1000))}
              />
            ) : mediaUrl ? (
              <audio
                key={`audio-${selectedDocId}`}
                ref={audioRef}
                src={mediaUrl}
                controls
                preload="metadata"
                className="w-full"
                onTimeUpdate={(e) => setCurrentMs(Math.round(e.currentTarget.currentTime * 1000))}
              />
            ) : null}

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative max-w-sm flex-1">
                <Search className="h-4 w-4 absolute left-2 top-2.5 text-muted-foreground" />
                <Input
                  className="pl-8"
                  placeholder="Pesquisar dentro da transcrição..."
                  value={segmentQuery}
                  onChange={(e) => setSegmentQuery(e.target.value)}
                  aria-label="Pesquisar na transcrição"
                />
              </div>
              {!isEditingSelected && segments.length > 0 && (
                <Button type="button" size="sm" variant="outline" onClick={startEditing}>
                  Editar segmentos
                </Button>
              )}
              {isEditingSelected && (
                <div className="flex gap-2">
                  <Button type="button" size="sm" onClick={() => void saveEditing()} disabled={saving || editingDocId !== selectedDocId}>
                    {saving ? 'Salvando...' : 'Salvar transcrição'}
                  </Button>
                  <Button type="button" size="sm" variant="ghost" onClick={() => setEditingDocId(null)}>
                    Cancelar
                  </Button>
                </div>
              )}
            </div>

            {!isEditingSelected && segments.length === 0 && !transcriptLoading && !transcriptError && (
              <p className="text-sm text-muted-foreground">
                Transcrição ainda não disponível (estado: {selectedDoc.status}).
              </p>
            )}

            {isEditingSelected ? (
              <div className="space-y-2">
                {draftSegments.map((seg, idx) => (
                  <div key={idx} className="rounded-md border p-2 space-y-1 text-sm">
                    <div className="flex gap-2 text-xs">
                      <Input
                        type="number"
                        className="max-w-[140px]"
                        value={seg.start_ms}
                        onChange={(e) =>
                          setDraftSegments((prev) =>
                            prev.map((s, i) => (i === idx ? { ...s, start_ms: Number(e.target.value) } : s)),
                          )
                        }
                        aria-label={`Início segmento ${idx + 1}`}
                      />
                      <Input
                        type="number"
                        className="max-w-[140px]"
                        value={seg.end_ms}
                        onChange={(e) =>
                          setDraftSegments((prev) =>
                            prev.map((s, i) => (i === idx ? { ...s, end_ms: Number(e.target.value) } : s)),
                          )
                        }
                        aria-label={`Fim segmento ${idx + 1}`}
                      />
                    </div>
                    <Input
                      value={seg.text}
                      onChange={(e) =>
                        setDraftSegments((prev) =>
                          prev.map((s, i) => (i === idx ? { ...s, text: e.target.value } : s)),
                        )
                      }
                      aria-label={`Texto segmento ${idx + 1}`}
                    />
                  </div>
                ))}
              </div>
            ) : (
              <div className="space-y-2 max-h-[480px] overflow-y-auto">
                {segmentMatches.map((seg, idx) => (
                  <div
                    key={seg.id || `${seg.segment_index}-${idx}`}
                    className={`rounded-md border p-3 text-sm space-y-1 ${
                      activeSegmentIndex >= 0 && segments[activeSegmentIndex]?.segment_index === seg.segment_index
                        ? 'border-primary bg-primary/5'
                        : ''
                    }`}
                  >
                    <button
                      type="button"
                      className="font-mono text-xs text-primary underline-offset-2 hover:underline"
                      onClick={() => seekTo(seg.start_ms)}
                    >
                      [{formatMs(seg.start_ms)} – {formatMs(seg.end_ms)}]
                    </button>
                    <p>{seg.text}</p>
                  </div>
                ))}
              </div>
            )}

            {segments.length === 0 && (
              <div className="space-y-2">
                <div className="text-sm font-medium">Conteúdo extraído</div>
                {extractedLoading ? (
                  <p className="text-xs text-muted-foreground">Carregando conteúdo extraído...</p>
                ) : extractedForSelected ? (
                  <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-md border bg-muted/30 p-3 text-xs">
                    {extractedForSelected}
                  </pre>
                ) : (
                  <p className="text-xs text-muted-foreground">Conteúdo extraído indisponível.</p>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  )
}

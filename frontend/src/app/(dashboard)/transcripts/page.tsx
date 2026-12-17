'use client'

import { useEffect, useMemo, useRef, useState } from 'react'
import apiClient from '@/lib/api/client'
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
  id: string
  segment_index: number
  start_ms: number
  end_ms: number
  text: string
}

const MEDIA_FORMATS = new Set(['mp3', 'wav', 'ogg', 'flac', 'aac', 'm4a', 'mp4', 'mkv', 'webm', 'avi', 'mov'])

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
  const [editing, setEditing] = useState(false)
  const [draftSegments, setDraftSegments] = useState<Segment[]>([])
  const [saving, setSaving] = useState(false)
  const audioRef = useRef<HTMLAudioElement | null>(null)
  const videoRef = useRef<HTMLVideoElement | null>(null)

  const loadDocuments = async () => {
    setLoading(true)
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
  }

  useEffect(() => {
    void loadDocuments()
    const timer = setInterval(() => void loadDocuments(), 10_000)
    return () => clearInterval(timer)
  }, [])

  useEffect(() => {
    return () => {
      if (mediaUrl) URL.revokeObjectURL(mediaUrl)
    }
  }, [mediaUrl])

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

  const loadTranscript = async (documentId: string) => {
    setSelectedDocId(documentId)
    setSegments([])
    setTranscriptError(null)
    setEditing(false)
    setSegmentQuery('')
    setCurrentMs(0)
    setMediaError(null)
    if (mediaUrl) {
      URL.revokeObjectURL(mediaUrl)
      setMediaUrl(null)
    }
    if (!documentId) return
    setTranscriptLoading(true)
    try {
      const resp = await apiClient.get(`/v1/transcripts/${encodeURIComponent(documentId)}`)
      setSegments(resp.data?.transcript?.segments || [])
      setLanguage(resp.data?.transcript?.language || 'pt')
    } catch (err) {
      setTranscriptError(getApiErrorMessage(err, (k) => k, 'Transcrição não encontrada ou acesso negado.'))
    } finally {
      setTranscriptLoading(false)
    }
    try {
      const dl = await apiClient.get(`/v1/documents/${encodeURIComponent(documentId)}/download`, {
        responseType: 'blob',
      })
      setMediaUrl(URL.createObjectURL(dl.data))
    } catch (err) {
      setMediaError(getApiErrorMessage(err, (k) => k, 'Reprodução indisponível (sem permissão de download ou mídia temporária).'))
    }
  }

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
    setDraftSegments(segments.map((s) => ({ ...s })))
    setEditing(true)
  }

  const saveEditing = async () => {
    if (!selectedDocId || saving) return
    setSaving(true)
    setTranscriptError(null)
    try {
      const payload = draftSegments.map((seg, idx) => ({
        segment_index: idx,
        start_ms: Math.max(0, Number(seg.start_ms)),
        end_ms: Math.max(Number(seg.start_ms), Number(seg.end_ms)),
        text: seg.text,
      }))
      const resp = await apiClient.put(`/v1/transcripts/${encodeURIComponent(selectedDocId)}`, {
        language: language || 'pt',
        segments: payload,
      })
      setSegments(resp.data?.transcript?.segments || [])
      setEditing(false)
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

  const activeSegmentId = useMemo(() => {
    const current = segments.find((s) => currentMs >= s.start_ms && currentMs <= s.end_ms)
    return current?.id || ''
  }, [segments, currentMs])

  return (
    <div className="h-full overflow-y-auto p-4 sm:p-6 space-y-6" data-testid="transcripts-page">
      <div>
        <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
          <Captions className="h-6 w-6" /> Transcrições de Áudio e Vídeo
        </h1>
        <p className="text-sm text-muted-foreground">
          Localize transcrições pela biblioteca, acompanhe o processamento, reproduza mídia e exporte SRT/VTT/MD/TXT.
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
                {libraryName(doc.library_id)} · {doc.original_filename || doc.title} · {doc.id}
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

            {mediaUrl && (selectedDoc.format === 'mp4' || selectedDoc.format === 'webm' || selectedDoc.format === 'mov' || selectedDoc.format === 'mkv') ? (
              <video
                ref={videoRef}
                src={mediaUrl}
                controls
                className="w-full max-h-80 rounded bg-black"
                onTimeUpdate={(e) => setCurrentMs(Math.round(e.currentTarget.currentTime * 1000))}
              />
            ) : mediaUrl ? (
              <audio
                ref={audioRef}
                src={mediaUrl}
                controls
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
              {!editing && segments.length > 0 && (
                <Button type="button" size="sm" variant="outline" onClick={startEditing}>
                  Editar segmentos
                </Button>
              )}
              {editing && (
                <div className="flex gap-2">
                  <Button type="button" size="sm" onClick={() => void saveEditing()} disabled={saving}>
                    {saving ? 'Salvando...' : 'Salvar transcrição'}
                  </Button>
                  <Button type="button" size="sm" variant="ghost" onClick={() => setEditing(false)}>
                    Cancelar
                  </Button>
                </div>
              )}
            </div>

            {!editing && segments.length === 0 && !transcriptLoading && !transcriptError && (
              <p className="text-sm text-muted-foreground">
                Transcrição ainda não disponível (estado: {selectedDoc.status}).
              </p>
            )}

            {editing ? (
              <div className="space-y-2">
                {draftSegments.map((seg, idx) => (
                  <div key={seg.id} className="rounded-md border p-2 space-y-1 text-sm">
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
                {segmentMatches.map((seg) => (
                  <div
                    key={seg.id}
                    className={`rounded-md border p-3 text-sm space-y-1 ${
                      activeSegmentId === seg.id ? 'border-primary bg-primary/5' : ''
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
          </CardContent>
        </Card>
      )}
    </div>
  )
}

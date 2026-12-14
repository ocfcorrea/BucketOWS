'use client'

import { useState } from 'react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import apiClient from '@/lib/api/client'
import { Captions, Download } from 'lucide-react'

interface Segment {
  id: string
  segment_index: number
  start_ms: number
  end_ms: number
  text: string
}

function formatMs(ms: number): string {
  const sec = Math.max(0, Math.floor(ms / 1000))
  const h = String(Math.floor(sec / 3600)).padStart(2, '0')
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, '0')
  const s = String(sec % 60).padStart(2, '0')
  return `${h}:${m}:${s}`
}

export default function TranscriptsPage() {
  const [documentId, setDocumentId] = useState('')
  const [segments, setSegments] = useState<Segment[]>([])
  const [language, setLanguage] = useState('')
  const [error, setError] = useState<string | null>(null)

  const loadTranscript = async () => {
    if (!documentId.trim()) return
    setError(null)
    try {
      const resp = await apiClient.get(`/v1/transcripts/${encodeURIComponent(documentId.trim())}`)
      setSegments(resp.data?.transcript?.segments || [])
      setLanguage(resp.data?.transcript?.language || 'pt')
    } catch {
      setError('Transcrição não encontrada ou acesso negado.')
      setSegments([])
    }
  }

  const exportFormat = async (fmt: 'txt' | 'md' | 'srt' | 'vtt') => {
    if (!documentId.trim()) return
    const resp = await apiClient.get(
      `/v1/transcripts/${encodeURIComponent(documentId.trim())}/export`,
      { params: { fmt }, responseType: 'blob' }
    )
    const url = URL.createObjectURL(resp.data)
    const a = document.createElement('a')
    a.href = url
    a.download = `transcricao.${fmt}`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
          <Captions className="h-6 w-6" /> Transcrições de Áudio e Vídeo
        </h1>
        <p className="text-sm text-muted-foreground">
          Processamento local com FFmpeg + Faster Whisper, timestamps verificáveis e exportação SRT/VTT/MD/TXT.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Consultar Transcrição</CardTitle>
          <CardDescription>Informe o identificador do documento de áudio ou vídeo</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex gap-2">
            <Input
              placeholder="document:..."
              value={documentId}
              onChange={(e) => setDocumentId(e.target.value)}
            />
            <Button onClick={loadTranscript}>Carregar</Button>
          </div>
          {error && <p className="text-sm text-destructive">{error}</p>}

          {segments.length > 0 && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs text-muted-foreground">Idioma detectado: {language}</span>
                <div className="flex gap-2">
                  {(['txt', 'md', 'srt', 'vtt'] as const).map((fmt) => (
                    <Button key={fmt} size="sm" variant="outline" onClick={() => exportFormat(fmt)}>
                      <Download className="h-3 w-3 mr-1" /> {fmt.toUpperCase()}
                    </Button>
                  ))}
                </div>
              </div>
              <div className="space-y-3">
                {segments.map((seg) => (
                  <div key={seg.id} className="rounded-md border p-3 text-sm space-y-1">
                    <div className="font-mono text-xs text-primary">
                      [{formatMs(seg.start_ms)} – {formatMs(seg.end_ms)}]
                    </div>
                    <p>{seg.text}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

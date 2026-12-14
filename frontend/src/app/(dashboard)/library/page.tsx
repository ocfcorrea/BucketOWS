'use client'

import { useEffect, useState } from 'react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import apiClient from '@/lib/api/client'
import { FolderPlus, Library, Shield, Trash2, Upload } from 'lucide-react'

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

export default function LibraryPage() {
  const [libraries, setLibraries] = useState<LibraryItem[]>([])
  const [selectedLibrary, setSelectedLibrary] = useState<string>('')
  const [documents, setDocuments] = useState<DocumentItem[]>([])
  const [newLibName, setNewLibName] = useState('')
  const [statusMsg, setStatusMsg] = useState<string | null>(null)
  const [showTrash, setShowTrash] = useState(false)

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

  useEffect(() => {
    void loadLibraries().catch(() => setStatusMsg('Erro ao carregar bibliotecas.'))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    if (selectedLibrary) {
      void loadDocuments(selectedLibrary, showTrash).catch(() =>
        setStatusMsg('Erro ao carregar documentos.')
      )
    }
  }, [selectedLibrary, showTrash])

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
        <div className="rounded-md border px-4 py-2 text-sm bg-muted/40">{statusMsg}</div>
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
              <Button type="submit" size="sm">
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
                  )}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}

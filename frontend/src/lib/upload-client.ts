export type UploadStage =
  | 'idle'
  | 'sending'
  | 'integrity'
  | 'quarantine'
  | 'antivirus'
  | 'approved'
  | 'rejected'
  | 'awaiting_processing'
  | 'processing'
  | 'completed'
  | 'failed'
  | 'cancelled'

export const UPLOAD_STAGE_LABELS: Record<UploadStage, string> = {
  idle: 'Pronto para enviar',
  sending: 'Enviando',
  integrity: 'Verificando integridade',
  quarantine: 'Em quarentena',
  antivirus: 'Analisando pelo antivírus',
  approved: 'Aprovado',
  rejected: 'Rejeitado',
  awaiting_processing: 'Aguardando processamento',
  processing: 'Processando',
  completed: 'Concluído',
  failed: 'Falha',
  cancelled: 'Cancelado',
}

export interface UploadProgressSnapshot {
  stage: UploadStage
  loadedBytes: number
  totalBytes: number
  percent: number
  speedBytesPerSecond: number
  etaSeconds: number | null
}

export interface UploadApiResponse {
  document?: {
    id: string
    status: string
    quarantine_status?: string
    quarantine_reason?: string | null
    format?: string
    title?: string
  }
  quarantine?: {
    status: string
    mime_type?: string
    engine?: string
    reason?: string
  }
  upload?: {
    bytes: number
    sha256: string
  }
  job?: {
    id: string
    status: string
  } | null
}

export class UploadRequestError extends Error {
  status: number
  detail: string
  code: string

  constructor(message: string, options: { status?: number; detail?: string; code?: string } = {}) {
    super(message)
    this.name = 'UploadRequestError'
    this.status = options.status ?? 0
    this.detail = options.detail ?? message
    this.code = options.code ?? 'upload_error'
  }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let value = bytes
  let idx = 0
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024
    idx += 1
  }
  const decimals = idx === 0 ? 0 : value >= 100 ? 1 : 2
  return `${value.toFixed(decimals)} ${units[idx]}`
}

export function formatTransferRate(bytesPerSecond: number): string {
  if (!Number.isFinite(bytesPerSecond) || bytesPerSecond <= 0) return '0 B/s'
  return `${formatBytes(bytesPerSecond)}/s`
}

export function formatEta(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return '—'
  const rounded = Math.ceil(seconds)
  if (rounded < 60) return `${rounded}s`
  const minutes = Math.floor(rounded / 60)
  const secs = rounded % 60
  if (minutes < 60) return `${minutes}m ${secs.toString().padStart(2, '0')}s`
  const hours = Math.floor(minutes / 60)
  const mins = minutes % 60
  return `${hours}h ${mins.toString().padStart(2, '0')}m`
}

export function describeUploadError(error: unknown, maxUploadMb: number): string {
  if (error instanceof UploadRequestError) {
    const detail = error.detail?.trim()
    if (error.code === 'timeout') {
      return 'Tempo limite do upload esgotado. Verifique a conexão e tente novamente.'
    }
    if (error.code === 'abort') {
      return 'Upload cancelado pelo usuário.'
    }
    if (error.status === 413) {
      return detail
        ? `Arquivo rejeitado: ${detail}`
        : `Arquivo excede o limite máximo permitido de ${maxUploadMb} MiB.`
    }
    if (error.status === 401) {
      return 'Sessão expirada ou não autenticada. Faça login novamente.'
    }
    if (error.status === 403) {
      return detail
        ? `Envio bloqueado por permissão/CSRF: ${detail}`
        : 'Sem permissão para enviar arquivos nesta biblioteca ou token CSRF inválido.'
    }
    if (error.status === 415 || error.status === 422) {
      return detail || 'Arquivo rejeitado pela validação de formato/segurança da quarentena.'
    }
    if (error.status === 429) {
      return detail || 'Limite de uploads simultâneos atingido. Aguarde e tente novamente.'
    }
    if (error.status === 503) {
      return detail || 'Uploads temporariamente suspensos pelo administrador.'
    }
    if (error.status === 507) {
      return detail || 'Armazenamento insuficiente para concluir o upload.'
    }
    if (error.status >= 500) {
      return detail || 'Falha interna ao processar o upload. Tente novamente.'
    }
    if (error.status === 400) {
      return detail || 'Upload interrompido ou incompleto; nenhum documento foi criado.'
    }
    return detail || 'Falha ao enviar o arquivo.'
  }
  if (error instanceof Error && error.name === 'AbortError') {
    return 'Upload cancelado pelo usuário.'
  }
  return 'Falha de rede durante o upload. Verifique a conexão e tente novamente.'
}

interface UploadDocumentOptions {
  apiBaseUrl: string
  file: File
  libraryId: string
  folderId?: string
  title?: string
  classification?: string
  csrfToken?: string
  signal?: AbortSignal
  onProgress?: (snapshot: UploadProgressSnapshot) => void
}

export function uploadDocumentStreaming({
  apiBaseUrl,
  file,
  libraryId,
  folderId,
  title,
  classification,
  csrfToken,
  signal,
  onProgress,
}: UploadDocumentOptions): Promise<UploadApiResponse> {
  return new Promise((resolve, reject) => {
    const params = new URLSearchParams()
    params.set('library_id', libraryId)
    params.set('filename', file.name || 'documento')
    if (folderId) params.set('folder_id', folderId)
    if (title) params.set('title', title)
    if (classification) params.set('classification', classification)
    const base = apiBaseUrl.replace(/\/+$/, '')
    const url = `${base}/api/v1/documents/upload?${params.toString()}`

    const xhr = new XMLHttpRequest()
    let startedAt = Date.now()
    let finished = false
    let abortReason: 'abort' | 'timeout' | null = null

    const emit = (
      stage: UploadStage,
      loadedBytes: number,
      totalBytes: number,
      elapsedSeconds: number,
    ) => {
      if (!onProgress) return
      const percent = totalBytes > 0 ? Math.min(100, (loadedBytes / totalBytes) * 100) : 0
      const speed = elapsedSeconds > 0 ? loadedBytes / elapsedSeconds : 0
      const eta =
        speed > 0 && totalBytes > loadedBytes ? (totalBytes - loadedBytes) / speed : 0
      onProgress({
        stage,
        loadedBytes,
        totalBytes,
        percent,
        speedBytesPerSecond: speed,
        etaSeconds: totalBytes > 0 && loadedBytes >= totalBytes ? 0 : eta,
      })
    }

    const finalize = () => {
      if (finished) return
      finished = true
      if (signal) signal.removeEventListener('abort', handleSignalAbort)
    }

    const handleSignalAbort = () => {
      abortReason = 'abort'
      xhr.abort()
    }

    xhr.open('POST', url, true)
    xhr.withCredentials = true
    xhr.timeout = 3_600_000
    xhr.setRequestHeader('Content-Type', 'application/octet-stream')
    xhr.setRequestHeader('Accept', 'application/json')
    if (csrfToken) {
      xhr.setRequestHeader('X-CSRF-Token', csrfToken)
    }

    xhr.upload.onloadstart = () => {
      startedAt = Date.now()
      emit('sending', 0, file.size, 0)
    }
    xhr.upload.onprogress = (event) => {
      const total = event.lengthComputable ? event.total : file.size
      const elapsed = Math.max(0.001, (Date.now() - startedAt) / 1000)
      emit(event.loaded >= total ? 'integrity' : 'sending', event.loaded, total, elapsed)
    }
    xhr.upload.onload = () => {
      const elapsed = Math.max(0.001, (Date.now() - startedAt) / 1000)
      emit('integrity', file.size, file.size, elapsed)
    }

    xhr.onload = () => {
      finalize()
      let payload: UploadApiResponse = {}
      try {
        payload = xhr.responseText ? (JSON.parse(xhr.responseText) as UploadApiResponse) : {}
      } catch {
        payload = {}
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(payload)
        return
      }
      const detail =
        typeof (payload as unknown as { detail?: unknown })?.detail === 'string'
          ? String((payload as unknown as { detail: string }).detail)
          : xhr.statusText || 'Falha no upload.'
      reject(
        new UploadRequestError(detail, {
          status: xhr.status,
          detail,
          code: xhr.status === 413 ? 'limit' : 'http_error',
        }),
      )
    }
    xhr.onerror = () => {
      finalize()
      reject(
        new UploadRequestError('Falha de rede durante o upload.', {
          status: 0,
          code: abortReason === 'abort' ? 'abort' : 'network',
        }),
      )
    }
    xhr.onabort = () => {
      finalize()
      reject(
        new UploadRequestError('Upload cancelado pelo usuário.', {
          status: 0,
          code: abortReason === 'abort' ? 'abort' : 'abort',
        }),
      )
    }
    xhr.ontimeout = () => {
      finalize()
      reject(
        new UploadRequestError('Tempo limite do upload esgotado.', {
          status: 0,
          code: 'timeout',
        }),
      )
    }
    if (signal) {
      if (signal.aborted) {
        handleSignalAbort()
      } else {
        signal.addEventListener('abort', handleSignalAbort, { once: true })
      }
    }
    xhr.send(file)
  })
}

'use client'

import { Button } from '@/components/ui/button'
import {
  UPLOAD_STAGE_LABELS,
  formatBytes,
  formatEta,
  formatTransferRate,
  type UploadStage,
} from '@/lib/upload-client'

export interface LibraryUploadState {
  fileName: string
  fileSize: number
  stage: UploadStage
  loadedBytes: number
  percent: number
  speedBytesPerSecond: number
  etaSeconds: number | null
  message?: string
  reason?: string
  sha256?: string
}

const STAGE_STYLES: Record<UploadStage, string> = {
  idle: 'bg-muted text-muted-foreground',
  sending: 'bg-blue-500/15 text-blue-700 dark:text-blue-300',
  integrity: 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300',
  quarantine: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
  antivirus: 'bg-purple-500/15 text-purple-700 dark:text-purple-300',
  approved: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
  rejected: 'bg-red-500/15 text-red-700 dark:text-red-300',
  awaiting_processing: 'bg-sky-500/15 text-sky-700 dark:text-sky-300',
  processing: 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300',
  completed: 'bg-emerald-600/15 text-emerald-700 dark:text-emerald-300',
  failed: 'bg-red-500/15 text-red-700 dark:text-red-300',
  cancelled: 'bg-muted text-muted-foreground',
}

export function UploadProgressPanel({
  state,
  maxUploadMb,
  onCancel,
}: {
  state: LibraryUploadState | null
  maxUploadMb: number
  onCancel?: () => void
}) {
  const isActive = state?.stage === 'sending' || state?.stage === 'integrity' || state?.stage === 'quarantine' || state?.stage === 'antivirus'
  return (
    <div className="rounded-md border p-3 space-y-2 text-sm" data-testid="upload-panel">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-muted-foreground" data-testid="upload-max-limit">
          Limite máximo permitido: {maxUploadMb} MiB ({formatBytes(maxUploadMb * 1024 * 1024)})
        </div>
        {state && (
          <span
            className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${STAGE_STYLES[state.stage]}`}
            data-testid="upload-stage"
            data-stage={state.stage}
          >
            {UPLOAD_STAGE_LABELS[state.stage]}
          </span>
        )}
      </div>

      {state && (
        <div className="space-y-2" data-testid="upload-progress" data-stage={state.stage}>
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-medium truncate max-w-full">{state.fileName}</span>
            <span>{state.percent.toFixed(1)}%</span>
          </div>
          <div
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(state.percent)}
            aria-label="Progresso do upload"
            className="h-2 w-full overflow-hidden rounded bg-muted"
          >
            <div
              className={`h-full transition-all ${
                state.stage === 'rejected' || state.stage === 'failed'
                  ? 'bg-red-500'
                  : state.stage === 'completed' || state.stage === 'approved'
                    ? 'bg-emerald-500'
                    : 'bg-primary'
              }`}
              style={{ width: `${Math.max(0, Math.min(100, state.percent))}%` }}
            />
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs text-muted-foreground sm:grid-cols-4">
            <span>
              Transferido: {formatBytes(state.loadedBytes)} / {formatBytes(state.fileSize)}
            </span>
            <span>Velocidade: {formatTransferRate(state.speedBytesPerSecond)}</span>
            <span>Tempo restante: {formatEta(state.etaSeconds)}</span>
            <span>Etapa: {UPLOAD_STAGE_LABELS[state.stage]}</span>
          </div>
          {state.sha256 && (
            <div className="text-xs text-muted-foreground break-all">
              SHA-256: <code>{state.sha256}</code>
            </div>
          )}
          {state.message && <div className="text-xs">{state.message}</div>}
          {state.reason && state.reason !== state.message && (
            <div className="text-xs text-muted-foreground">{state.reason}</div>
          )}
          {isActive && onCancel && (
            <Button type="button" size="sm" variant="destructive" onClick={onCancel}>
              Cancelar upload
            </Button>
          )}
        </div>
      )}
    </div>
  )
}

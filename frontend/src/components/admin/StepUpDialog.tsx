'use client'

import { useCallback, useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

interface StepUpDialogProps {
  open: boolean
  title: string
  description?: string
  confirmLabel?: string
  onCancel: () => void
  onConfirm: (password: string) => Promise<void>
}

/**
 * Diálogo seguro de reautenticação (step-up) — substitui `window.prompt`.
 * Campo type=password, validação, estado de carregamento, erro e limpeza total
 * do segredo ao fechar/cancelar/concluir.
 */
export function StepUpDialog({
  open,
  title,
  description,
  confirmLabel = 'Confirmar',
  onCancel,
  onConfirm,
}: StepUpDialogProps) {
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const inputRef = useRef<HTMLInputElement | null>(null)

  const clearSecret = useCallback(() => {
    setPassword('')
    setError(null)
    if (inputRef.current) {
      inputRef.current.value = ''
    }
  }, [])

  useEffect(() => {
    if (!open) {
      clearSecret()
      return
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) {
        clearSecret()
        onCancel()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open, busy, clearSecret, onCancel])

  if (!open) return null

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (busy) return
    if (!password) {
      setError('Informe sua senha atual para confirmar a operação.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      await onConfirm(password)
      clearSecret()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha na reautenticação step-up.')
    } finally {
      setBusy(false)
    }
  }

  const handleCancel = () => {
    if (busy) return
    clearSecret()
    onCancel()
  }

  return (
    <div
      className="fixed inset-0 z-[60] flex items-center justify-center bg-black/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      data-testid="step-up-dialog"
    >
      <form onSubmit={handleSubmit} className="w-full max-w-md rounded-lg border bg-background p-4 shadow-lg space-y-3">
        <div>
          <h2 className="text-base font-semibold">{title}</h2>
          {description && <p className="text-xs text-muted-foreground mt-1">{description}</p>}
        </div>
        <Input
          ref={inputRef}
          type="password"
          autoComplete="current-password"
          placeholder="Senha atual"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          disabled={busy}
          aria-label="Senha atual (step-up)"
          data-testid="step-up-password"
          autoFocus
        />
        {error && (
          <p className="text-xs text-destructive" role="alert" data-testid="step-up-error">{error}</p>
        )}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={handleCancel} disabled={busy}>
            Cancelar
          </Button>
          <Button type="submit" disabled={busy || !password}>
            {busy ? 'Confirmando...' : confirmLabel}
          </Button>
        </div>
      </form>
    </div>
  )
}

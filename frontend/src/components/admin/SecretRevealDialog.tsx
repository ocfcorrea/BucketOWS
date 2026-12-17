'use client'

import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Check, Copy, Eye, EyeOff } from 'lucide-react'
import { focusableElements, registerModalFocus } from './dialog-focus'

interface SecretRevealDialogProps {
  title: string
  description?: string
  secret: string
  expiresInfo?: string
  onClose: () => void
  /** Controle habilitado alternativo para restauração de foco quando o acionador não for utilizável. */
  fallbackFocusId?: string
}

/**
 * Exibe um segredo de uso único (token de recuperação, token de conta de serviço)
 * apenas no momento autorizado, com copiar, ocultar e encerramento seguro.
 * O segredo nunca é persistido em localStorage/sessionStorage.
 */
export function SecretRevealDialog({
  title,
  description,
  secret,
  expiresInfo,
  onClose,
  fallbackFocusId,
}: SecretRevealDialogProps) {
  const [visible, setVisible] = useState(true)
  const [copied, setCopied] = useState(false)
  const dialogRef = useRef<HTMLDivElement | null>(null)
  const closeRef = useRef<HTMLButtonElement | null>(null)
  const onCloseRef = useRef(onClose)

  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

  useEffect(() => {
    // O ciclo de foco é capturado uma única vez na abertura; `onClose` inline não o reinicia.
    const registration = registerModalFocus({ fallbackFocusId })
    closeRef.current?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onCloseRef.current()
        return
      }
      if (e.key === 'Tab' && dialogRef.current) {
        const focusables = focusableElements(dialogRef.current)
        if (focusables.length === 0) {
          e.preventDefault()
          dialogRef.current.focus()
          return
        }
        const first = focusables[0]
        const last = focusables[focusables.length - 1]
        const active = document.activeElement
        const atContainer = active === dialogRef.current
        if (e.shiftKey) {
          if (active === first || atContainer || !dialogRef.current.contains(active)) {
            e.preventDefault()
            last.focus()
          }
        } else if (active === last || atContainer || !dialogRef.current.contains(active)) {
          e.preventDefault()
          first.focus()
        }
      }
    }
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('keydown', onKey)
      const target = registration.unregister()
      if (target && typeof target.focus === 'function') {
        target.focus()
      }
    }
  }, [fallbackFocusId])

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(secret)
      setCopied(true)
    } catch {
      setCopied(false)
    }
  }

  return (
    <div
      ref={dialogRef}
      tabIndex={-1}
      className="fixed inset-0 z-[60] flex items-center justify-center bg-black/50 p-4 outline-none"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      data-testid="secret-reveal-dialog"
    >
      <div className="w-full max-w-lg rounded-lg border bg-background p-4 shadow-lg space-y-3">
        <div>
          <h2 className="text-base font-semibold">{title}</h2>
          {description && <p className="text-xs text-muted-foreground mt-1">{description}</p>}
        </div>
        <div className="rounded-md border border-amber-500/50 bg-amber-500/10 p-3 text-sm space-y-2">
          <code className="break-all block" data-testid="secret-value">
            {visible ? secret : '••••••••••••••••••••••••••••••••'}
          </code>
          <div className="flex flex-wrap gap-2">
            <Button type="button" size="sm" variant="outline" onClick={() => setVisible((v) => !v)}>
              {visible ? <EyeOff className="h-3.5 w-3.5 mr-1" /> : <Eye className="h-3.5 w-3.5 mr-1" />}
              {visible ? 'Ocultar' : 'Mostrar'}
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={() => void copy()}>
              {copied ? <Check className="h-3.5 w-3.5 mr-1" /> : <Copy className="h-3.5 w-3.5 mr-1" />}
              {copied ? 'Copiado' : 'Copiar'}
            </Button>
          </div>
        </div>
        {expiresInfo && <p className="text-xs text-muted-foreground">{expiresInfo}</p>}
        <p className="text-xs text-destructive">
          Este segredo é exibido apenas uma vez e não é armazenado pela aplicação. Copie-o agora.
        </p>
        <div className="flex justify-end">
          <Button ref={closeRef} type="button" onClick={onClose} data-testid="secret-reveal-close">
            Fechar
          </Button>
        </div>
      </div>
    </div>
  )
}

'use client'

import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Check, Copy, Eye, EyeOff } from 'lucide-react'

interface SecretRevealDialogProps {
  title: string
  description?: string
  secret: string
  expiresInfo?: string
  onClose: () => void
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
}: SecretRevealDialogProps) {
  const [visible, setVisible] = useState(true)
  const [copied, setCopied] = useState(false)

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
      className="fixed inset-0 z-[60] flex items-center justify-center bg-black/50 p-4"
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
          <Button type="button" onClick={onClose} data-testid="secret-reveal-close">
            Fechar
          </Button>
        </div>
      </div>
    </div>
  )
}

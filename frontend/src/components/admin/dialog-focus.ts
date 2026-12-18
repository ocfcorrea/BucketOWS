/**
 * Pilha de foco para diálogos administrativos sequenciais.
 *
 * Garante que:
 * - o elemento acionador seja capturado antes de o primeiro modal mover o foco;
 * - ao abrir um segundo modal no lugar do primeiro (ex.: step-up -> revelação de segredo),
 *   o foco seja transferido para o novo modal e o acionador original permaneça como destino
 *   de restauração quando o último modal fechar;
 * - um modal que fecha enquanto outro permanece aberto não roube o foco do modal ativo;
 * - destinos desconectados/desabilitados sejam ignorados, com fallback explícito opcional.
 */
interface OpenDialogEntry {
  id: symbol
}

const openDialogs: OpenDialogEntry[] = []
let lastTrigger: HTMLElement | null = null

export interface ModalFocusOptions {
  /** ID de um controle habilitado alternativo (ex.: campo de formulário) quando o acionador não for utilizável. */
  fallbackFocusId?: string
}

export interface ModalFocusRegistration {
  returnFocus: HTMLElement | null
  unregister: () => HTMLElement | null
}

function isUsableFocusTarget(el: HTMLElement | null | undefined): el is HTMLElement {
  if (!el || el.isConnected === false) return false
  if (el.hasAttribute('disabled')) return false
  if (el.getAttribute('aria-disabled') === 'true') return false
  if (el.tabIndex === -1) return false
  return true
}

export function registerModalFocus(
  options: ModalFocusOptions = {},
): ModalFocusRegistration {
  const active =
    typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null
  const insideDialog = active ? active.closest('[role="dialog"]') !== null : false
  const directTrigger =
    active &&
    !insideDialog &&
    active !== document.body &&
    isUsableFocusTarget(active)
      ? active
      : null
  const rememberedTrigger = isUsableFocusTarget(lastTrigger) ? lastTrigger : null
  const returnFocus = directTrigger ?? rememberedTrigger
  if (returnFocus) lastTrigger = returnFocus
  const id = Symbol('admin-dialog')
  openDialogs.push({ id })
  return {
    returnFocus,
    unregister: () => {
      const idx = openDialogs.findIndex((entry) => entry.id === id)
      if (idx >= 0) openDialogs.splice(idx, 1)
      if (openDialogs.length > 0) {
        // Outro modal segue aberto e assume o foco/restauração.
        return null
      }
      let target: HTMLElement | null = null
      if (isUsableFocusTarget(returnFocus)) {
        target = returnFocus
      } else if (isUsableFocusTarget(lastTrigger)) {
        target = lastTrigger
      } else if (options.fallbackFocusId) {
        const fallback =
          typeof document !== 'undefined'
            ? document.getElementById(options.fallbackFocusId)
            : null
        if (isUsableFocusTarget(fallback)) {
          target = fallback
        }
      }
      lastTrigger = null
      return target
    },
  }
}

export function focusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(
    container.querySelectorAll<HTMLElement>(
      'button, input, select, textarea, a[href], [tabindex]:not([tabindex="-1"])',
    ),
  ).filter(
    (el) =>
      !el.hasAttribute('disabled') &&
      el.getAttribute('aria-disabled') !== 'true' &&
      el.tabIndex !== -1,
  )
}

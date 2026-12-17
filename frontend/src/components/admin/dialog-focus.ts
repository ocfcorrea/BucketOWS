/**
 * Pilha de foco para diálogos administrativos sequenciais.
 *
 * Garante que:
 * - o elemento acionador seja capturado antes de o primeiro modal mover o foco;
 * - ao abrir um segundo modal no lugar do primeiro (ex.: step-up -> revelação de segredo),
 *   o foco seja transferido para o novo modal e o acionador original permaneça como destino
 *   de restauração quando o último modal fechar;
 * - um modal que fecha enquanto outro permanece aberto não roube o foco do modal ativo.
 */
interface OpenDialogEntry {
  id: symbol
}

const openDialogs: OpenDialogEntry[] = []
let lastTrigger: HTMLElement | null = null

export interface ModalFocusRegistration {
  returnFocus: HTMLElement | null
  unregister: () => HTMLElement | null
}

export function registerModalFocus(): ModalFocusRegistration {
  const active =
    typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null
  const insideDialog = active ? active.closest('[role="dialog"]') !== null : false
  const directTrigger =
    active && !insideDialog && active !== document.body ? active : null
  const candidate = directTrigger ?? lastTrigger
  const returnFocus =
    candidate && candidate.isConnected !== false ? candidate : null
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
      const target =
        returnFocus && returnFocus.isConnected !== false
          ? returnFocus
          : lastTrigger && lastTrigger.isConnected !== false
            ? lastTrigger
            : null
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

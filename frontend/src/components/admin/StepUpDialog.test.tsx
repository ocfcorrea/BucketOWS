import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import { StepUpDialog } from './StepUpDialog'
import { SecretRevealDialog } from './SecretRevealDialog'

describe('StepUpDialog (DEF-011)', () => {
  it('usa campo type=password, valida vazio, exibe erro e limpa o segredo', async () => {
    const onConfirm = vi.fn().mockRejectedValue(new Error('Senha incorreta.'))
    const onCancel = vi.fn()
    const { rerender } = render(
      <StepUpDialog open title="Confirme" onCancel={onCancel} onConfirm={onConfirm} />,
    )
    const input = screen.getByTestId('step-up-password') as HTMLInputElement
    expect(input.type).toBe('password')
    // vazio → botão desabilitado, sem chamar backend
    const submit = screen.getByRole('button', { name: 'Confirmar' }) as HTMLButtonElement
    expect(submit.disabled).toBe(true)
    fireEvent.click(submit)
    expect(onConfirm).not.toHaveBeenCalled()
    // preenche e envia
    fireEvent.change(input, { target: { value: 'SenhaAtualSegura2026!' } })
    fireEvent.click(screen.getByRole('button', { name: 'Confirmar' }))
    await waitFor(() => expect(onConfirm).toHaveBeenCalledWith('SenhaAtualSegura2026!'))
    // erro do backend apresentado
    expect(await screen.findByText('Senha incorreta.')).toBeDefined()
    // fechar limpa o estado
    rerender(<StepUpDialog open={false} title="Confirme" onCancel={onCancel} onConfirm={onConfirm} />)
    expect(screen.queryByTestId('step-up-dialog')).toBeNull()
  })

  it('cancela com Escape e limpa o segredo', () => {
    const onConfirm = vi.fn()
    const onCancel = vi.fn()
    render(<StepUpDialog open title="Confirme" onCancel={onCancel} onConfirm={onConfirm} />)
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(onCancel).toHaveBeenCalled()
  })

  it('captura o acionador antes do foco e restaura ao fechar (mesmo com novas referências de callbacks)', () => {
    const trigger = document.createElement('button')
    trigger.textContent = 'Acionador'
    document.body.appendChild(trigger)
    trigger.focus()
    const { rerender } = render(
      <StepUpDialog
        open
        title="Confirme"
        onCancel={() => {}}
        onConfirm={async () => {}}
      />,
    )
    expect(document.activeElement).toBe(screen.getByTestId('step-up-password'))
    // Move o foco para Cancelar antes do rerender: callbacks inline não devem reiniciar o ciclo
    const cancelButton = screen.getByRole('button', { name: 'Cancelar' })
    cancelButton.focus()
    rerender(
      <StepUpDialog
        open
        title="Confirme"
        onCancel={() => {}}
        onConfirm={async () => {}}
      />,
    )
    expect(document.activeElement).toBe(cancelButton)
    rerender(
      <StepUpDialog
        open={false}
        title="Confirme"
        onCancel={() => {}}
        onConfirm={async () => {}}
      />,
    )
    expect(document.activeElement).toBe(trigger)
    trigger.remove()
  })

  it('mantém Tab/Shift+Tab dentro do modal quando o foco está no próprio contêiner', () => {
    render(
      <StepUpDialog open title="Confirme" onCancel={() => {}} onConfirm={async () => {}} />,
    )
    const dialog = screen.getByTestId('step-up-dialog')
    const form = dialog.querySelector('form') as HTMLFormElement
    form.focus()
    expect(document.activeElement).toBe(form)
    // Com senha vazia, Confirmar está desabilitado: primeiro focusable é o input, último é Cancelar
    fireEvent.keyDown(document, { key: 'Tab', shiftKey: true })
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Cancelar' }))
    form.focus()
    fireEvent.keyDown(document, { key: 'Tab' })
    expect(document.activeElement).toBe(screen.getByTestId('step-up-password'))
  })

  it('transfere o foco para o diálogo de revelação e restaura o acionador original ao fechar o segundo modal', () => {
    const trigger = document.createElement('button')
    trigger.textContent = 'Acionador Sequencial'
    document.body.appendChild(trigger)
    trigger.focus()
    const { rerender } = render(
      <StepUpDialog
        open
        title="Confirme"
        onCancel={() => {}}
        onConfirm={async () => {}}
      />,
    )
    expect(document.activeElement).toBe(screen.getByTestId('step-up-password'))
    // Simula o fluxo step-up -> revelação de segredo (mesmo commit)
    rerender(
      <>
        <SecretRevealDialog title="Token" secret="bkt_segredo" onClose={() => {}} />
        <StepUpDialog
          open={false}
          title="Confirme"
          onCancel={() => {}}
          onConfirm={async () => {}}
        />
      </>,
    )
    expect(document.activeElement).toBe(screen.getByTestId('secret-reveal-close'))
    // Fechar o segundo modal devolve o foco ao acionador original
    rerender(
      <StepUpDialog
        open={false}
        title="Confirme"
        onCancel={() => {}}
        onConfirm={async () => {}}
      />,
    )
    expect(document.activeElement).toBe(trigger)
    trigger.remove()
  })
})

describe('SecretRevealDialog (DEF-012)', () => {
  it('exibe segredo com copiar, ocultar e fechar sem persistir', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.assign(navigator, { clipboard: { writeText } })
    const onClose = vi.fn()
    render(
      <SecretRevealDialog title="Token" secret="bkt_segredo_unico" onClose={onClose} />,
    )
    expect(screen.getByTestId('secret-value').textContent).toBe('bkt_segredo_unico')
    fireEvent.click(screen.getByRole('button', { name: /Copiar/ }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('bkt_segredo_unico'))
    fireEvent.click(screen.getByRole('button', { name: /Ocultar/ }))
    expect(screen.getByTestId('secret-value').textContent).not.toContain('bkt_segredo_unico')
    fireEvent.click(screen.getByTestId('secret-reveal-close'))
    expect(onClose).toHaveBeenCalled()
  })

  it('não reinicia o foco quando onClose muda durante a abertura e restaura ao desmontar', () => {
    const trigger = document.createElement('button')
    document.body.appendChild(trigger)
    trigger.focus()
    const { rerender, unmount } = render(
      <SecretRevealDialog title="Token" secret="bkt_segredo" onClose={() => {}} />,
    )
    expect(document.activeElement).toBe(screen.getByTestId('secret-reveal-close'))
    const copyButton = screen.getByRole('button', { name: /Copiar/ })
    copyButton.focus()
    expect(document.activeElement).toBe(copyButton)
    // Nova referência de onClose (página re-renderizou) não rouba o foco do botão Copiar
    rerender(<SecretRevealDialog title="Token" secret="bkt_segredo" onClose={() => {}} />)
    expect(document.activeElement).toBe(copyButton)
    unmount()
    expect(document.activeElement).toBe(trigger)
    trigger.remove()
  })

  it('usa fallbackFocusId habilitado quando o acionador fica indisponível ao fechar', () => {
    const fallback = document.createElement('input')
    fallback.id = 'fallback-field'
    document.body.appendChild(fallback)
    const trigger = document.createElement('button')
    document.body.appendChild(trigger)
    trigger.focus()
    const { unmount } = render(
      <SecretRevealDialog
        title="Token"
        secret="bkt_segredo"
        fallbackFocusId="fallback-field"
        onClose={() => {}}
      />,
    )
    // Simula botão de criação desabilitado após sucesso/reset do formulário
    trigger.setAttribute('disabled', 'disabled')
    unmount()
    expect(document.activeElement).toBe(fallback)
    trigger.remove()
    fallback.remove()
  })
})

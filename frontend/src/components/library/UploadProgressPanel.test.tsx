import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { UploadProgressPanel } from './UploadProgressPanel'

describe('UploadProgressPanel', () => {
  it('shows the configured maximum upload limit before any upload', () => {
    render(<UploadProgressPanel state={null} maxUploadMb={2000} />)
    expect(screen.getByTestId('upload-max-limit')).toHaveTextContent('2000 MiB')
  })

  it('shows progress, speed, eta, stage and cancel action while sending', () => {
    const onCancel = vi.fn()
    render(
      <UploadProgressPanel
        maxUploadMb={2000}
        onCancel={onCancel}
        state={{
          fileName: 'video.mp4',
          fileSize: 2048 * 1024 * 1024,
          stage: 'sending',
          loadedBytes: 1024 * 1024 * 1024,
          percent: 50,
          speedBytesPerSecond: 10 * 1024 * 1024,
          etaSeconds: 102.4,
          message: 'Enviando video.mp4',
        }}
      />,
    )
    expect(screen.getByTestId('upload-stage')).toHaveTextContent('Enviando')
    expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '50')
    expect(screen.getByText(/Velocidade:/)).toHaveTextContent('10.00 MiB/s')
    expect(screen.getByText(/Tempo restante:/)).toHaveTextContent('1m 43s')
    fireEvent.click(screen.getByRole('button', { name: 'Cancelar upload' }))
    expect(onCancel).toHaveBeenCalledTimes(1)
  })

  it.each([
    ['integrity', 'Verificando integridade'],
    ['quarantine', 'Em quarentena'],
    ['antivirus', 'Analisando pelo antivírus'],
    ['approved', 'Aprovado'],
    ['rejected', 'Rejeitado'],
    ['awaiting_processing', 'Aguardando processamento'],
    ['processing', 'Processando'],
    ['completed', 'Concluído'],
    ['failed', 'Falha'],
  ] as const)('distinguishes stage %s', (stage, label) => {
    render(
      <UploadProgressPanel
        maxUploadMb={2000}
        state={{
          fileName: 'arquivo.pdf',
          fileSize: 1024,
          stage,
          loadedBytes: 1024,
          percent: 100,
          speedBytesPerSecond: 0,
          etaSeconds: 0,
          message: `Etapa ${label}`,
        }}
      />,
    )
    expect(screen.getByTestId('upload-stage')).toHaveTextContent(label)
    expect(screen.getByTestId('upload-progress')).toHaveAttribute('data-stage', stage)
  })
})

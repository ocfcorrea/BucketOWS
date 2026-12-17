/* eslint-disable @typescript-eslint/no-explicit-any */
import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, afterEach } from 'vitest'
import { usePathname } from 'next/navigation'
import { AppSidebar } from './AppSidebar'
import { useSidebarStore } from '@/lib/stores/sidebar-store'
import { useAuth } from '@/lib/hooks/use-auth'

vi.mock('@/components/ui/tooltip', () => ({
  TooltipProvider: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  Tooltip: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  TooltipTrigger: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  TooltipContent: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}))

vi.mock('@/components/common/ThemeToggle', () => ({
  ThemeToggle: ({ iconOnly }: { iconOnly?: boolean }) => <button>theme {iconOnly ? 'icon' : 'full'}</button>,
}))
vi.mock('@/components/common/LanguageToggle', () => ({
  LanguageToggle: ({ iconOnly }: { iconOnly?: boolean }) => <button>language {iconOnly ? 'icon' : 'full'}</button>,
}))

describe('AppSidebar', () => {
  afterEach(() => {
    vi.mocked(usePathname).mockReturnValue('')
    vi.mocked(useAuth).mockReturnValue({
      permissions: [],
      logout: vi.fn(),
    } as any)
  })

  it('highlights only the active route and hides legacy modules by default', () => {
    vi.mocked(usePathname).mockReturnValue('/library')
    vi.mocked(useAuth).mockReturnValue({
      permissions: ['ai.models.read'],
      logout: vi.fn(),
    } as any)

    const { container } = render(<AppSidebar />)
    const libraryButton = container.querySelector('a[href="/library"] button')
    expect(libraryButton?.className).toContain('font-semibold')
    expect(screen.queryByText('Cadernos (legado)')).toBeNull()
    expect(screen.getByText('Bibliotecas')).toBeDefined()
    expect(screen.getByText('Transcrições')).toBeDefined()
  })

  it('shows only authorized admin modules based on permissions', () => {
    vi.mocked(useAuth).mockReturnValue({
      permissions: ['users.read'],
      logout: vi.fn(),
    } as any)
    render(<AppSidebar />)
    expect(screen.getByText('Usuários')).toBeDefined()
    expect(screen.queryByRole('link', { name: /Central de Segurança/ })).toBeNull()
  })

  it('shows the BucketOWS brand and navigation when expanded', () => {
    vi.mocked(useAuth).mockReturnValue({
      permissions: ['system.security.read'],
      logout: vi.fn(),
    } as any)
    render(<AppSidebar />)
    expect(screen.getByText('BucketOWS')).toBeDefined()
    expect(screen.getByText('Visão Geral')).toBeDefined()
    expect(screen.getByText('Bibliotecas')).toBeDefined()
    expect(screen.getByText('Central de Segurança')).toBeDefined()
  })

  it('toggles collapse state when clicking handle', () => {
    vi.mocked(useSidebarStore).mockReturnValue({
      isCollapsed: false,
      toggleCollapse: vi.fn(),
    } as any)
    render(<AppSidebar />)
    fireEvent.click(screen.getByTestId('sidebar-toggle'))
  })

  it('shows collapsed icons-only view when isCollapsed is true', () => {
    vi.mocked(useSidebarStore).mockReturnValue({
      isCollapsed: true,
      toggleCollapse: vi.fn(),
    } as any)
    render(<AppSidebar />)
    expect(screen.queryByText('BucketOWS')).toBeNull()
    // No ambiente de teste o mock do i18n retorna a chave literal.
    expect(screen.getByRole('button', { name: /expandSidebar|Expandir/i })).toBeDefined()
  })
})

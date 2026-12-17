import { describe, it, expect } from 'vitest'
import {
  getVisibleNavigation,
  canAccessNavItem,
  buildBreadcrumbs,
  isSafeInternalRedirect,
  legacyModulesVisible,
  NAVIGATION_SECTIONS,
  findNavItemForPath,
} from './registry'

describe('navigation registry', () => {
  it('oculta módulos legados por padrão em produção', () => {
    const labels = getVisibleNavigation(['libraries.read']).flatMap((s) =>
      s.items.map((i) => i.label),
    )
    expect(labels).toContain('Bibliotecas')
    expect(labels).toContain('Transcrições')
    expect(labels.some((l) => l.includes('Caderno'))).toBe(false)
    expect(labels.some((l) => l.includes('Fonte'))).toBe(false)
    expect(legacyModulesVisible(false)).toBe(false)
  })

  it('exibe módulos legados apenas com opt-in explícito', () => {
    const labels = getVisibleNavigation(['libraries.read'], true).flatMap((s) =>
      s.items.map((i) => i.label),
    )
    expect(labels.some((l) => l.includes('Caderno'))).toBe(true)
  })

  it('condiciona módulos administrativos a permissões explícitas', () => {
    const without = getVisibleNavigation(['libraries.read']).flatMap((s) =>
      s.items.map((i) => i.href),
    )
    expect(without).not.toContain('/admin/users')
    expect(without).not.toContain('/admin/security')

    const withPerms = getVisibleNavigation(['users.read', 'system.security.read']).flatMap(
      (s) => s.items.map((i) => i.href),
    )
    expect(withPerms).toContain('/admin/users')
    expect(withPerms).toContain('/admin/security')
    expect(withPerms).not.toContain('/admin/backup')
  })

  it('não expõe admin quando usuário sem permissões está autenticado', () => {
    const item = NAVIGATION_SECTIONS.flatMap((s) => s.items).find((i) => i.href === '/admin/users')!
    expect(canAccessNavItem(item, [])).toBe(false)
  })

  it('gera breadcrumbs a partir do registro central', () => {
    const crumbs = buildBreadcrumbs('/admin/security')
    expect(crumbs[0].label).toBe('Administração')
    expect(crumbs.map((c) => c.href)).toContain('/admin')
  })

  it('valida destinos de redirecionamento interno', () => {
    expect(isSafeInternalRedirect('/library')).toBe(true)
    expect(isSafeInternalRedirect('/admin/users?tab=1')).toBe(true)
    expect(isSafeInternalRedirect('//evil.example')).toBe(false)
    expect(isSafeInternalRedirect('https://evil.example')).toBe(false)
    expect(isSafeInternalRedirect('/\\evil.example')).toBe(false)
    expect(isSafeInternalRedirect('javascript:alert(1)')).toBe(false)
    expect(isSafeInternalRedirect(null)).toBe(false)
  })

  it('encontra o item mais específico para o pathname', () => {
    expect(findNavItemForPath('/admin/users')?.href).toBe('/admin/users')
    expect(findNavItemForPath('/library')?.href).toBe('/library')
  })
})

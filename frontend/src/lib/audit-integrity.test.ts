import { describe, expect, it } from 'vitest'
import {
  auditIntegrityBadgeVariant,
  auditIntegrityLabel,
  resolveAuditIntegrityState,
} from './audit-integrity'

describe('audit-integrity (P0.4)', () => {
  it('resolve estado explícito antes do legado e nunca declara intact sem evidência', () => {
    expect(resolveAuditIntegrityState('intact', false)).toBe('intact')
    expect(resolveAuditIntegrityState('compromised', true)).toBe('compromised')
    expect(resolveAuditIntegrityState('intact_with_pending', true)).toBe('intact_with_pending')
    expect(resolveAuditIntegrityState('verification_required', true)).toBe('verification_required')
    expect(resolveAuditIntegrityState(undefined, true)).toBe('intact')
    expect(resolveAuditIntegrityState(undefined, false)).toBe('compromised')
    expect(resolveAuditIntegrityState(undefined, undefined)).toBe('verification_required')
    expect(resolveAuditIntegrityState(null, null)).toBe('verification_required')
  })

  it('rótulos e variantes de badge refletem os estados canônicos', () => {
    expect(auditIntegrityLabel('intact')).toBe('Íntegra')
    expect(auditIntegrityLabel('intact_with_pending')).toBe('Íntegra com pendências')
    expect(auditIntegrityLabel('verification_required')).toBe('Verificação necessária')
    expect(auditIntegrityLabel('compromised')).toBe('Comprometida')
    expect(auditIntegrityLabel('violated')).toBe('Comprometida')
    expect(auditIntegrityLabel('unavailable')).toBe('Indisponível')
    expect(auditIntegrityLabel('unknown')).toBe('Indisponível')
    expect(auditIntegrityLabel('intact', { prefix: 'Auditoria' })).toBe('Auditoria íntegra')
    expect(auditIntegrityLabel('compromised', { prefix: 'Auditoria' })).toBe('Auditoria comprometida')

    expect(auditIntegrityBadgeVariant('intact')).toBe('default')
    expect(auditIntegrityBadgeVariant('compromised')).toBe('destructive')
    expect(auditIntegrityBadgeVariant('violated')).toBe('destructive')
    expect(auditIntegrityBadgeVariant('verification_required')).toBe('secondary')
    expect(auditIntegrityBadgeVariant('intact_with_pending')).toBe('secondary')
    expect(auditIntegrityBadgeVariant('unavailable')).toBe('secondary')
  })
})

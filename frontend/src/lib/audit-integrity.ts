export type AuditIntegrityState =
  | 'intact'
  | 'intact_with_pending'
  | 'verification_required'
  | 'compromised'
  | 'unavailable'
  | 'violated'
  | 'unknown'
  | string

export function resolveAuditIntegrityState(
  explicitState?: string | null,
  legacyValid?: boolean | null,
): AuditIntegrityState {
  if (explicitState) return explicitState
  if (legacyValid === true) return 'intact'
  if (legacyValid === false) return 'compromised'
  return 'verification_required'
}

export function auditIntegrityLabel(
  state: AuditIntegrityState,
  options: { prefix?: string } = {},
): string {
  const prefix = options.prefix ?? ''
  switch (state) {
    case 'intact':
      return prefix ? `${prefix} íntegra` : 'Íntegra'
    case 'intact_with_pending':
      return prefix ? `${prefix} íntegra com pendências` : 'Íntegra com pendências'
    case 'verification_required':
      return 'Verificação necessária'
    case 'compromised':
    case 'violated':
      return prefix ? `${prefix} comprometida` : 'Comprometida'
    case 'unavailable':
    case 'unknown':
      return 'Indisponível'
    default:
      return 'Verificação necessária'
  }
}

export function auditIntegrityBadgeVariant(
  state: AuditIntegrityState,
): 'default' | 'secondary' | 'destructive' | 'outline' {
  if (state === 'intact') return 'default'
  if (state === 'compromised' || state === 'violated') return 'destructive'
  return 'secondary'
}

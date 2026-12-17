/**
 * Política oficial de autenticação do BucketOWS (espelha o backend).
 * Mantida em um único módulo para que bootstrap, recuperação e conta usem
 * exatamente os mesmos limites.
 */
export interface AuthPolicy {
  password_min_length: number
  password_max_length: number
  username_min_length: number
  username_max_length: number
  full_name_min_length: number
  full_name_max_length: number
  bootstrap_token_ttl_hours: number
  session_idle_timeout_seconds: number
  legacy_unscoped_routers_enabled: boolean
  mfa_totp_enabled: boolean
}

export const DEFAULT_AUTH_POLICY: AuthPolicy = {
  password_min_length: 15,
  password_max_length: 256,
  username_min_length: 3,
  username_max_length: 64,
  full_name_min_length: 2,
  full_name_max_length: 120,
  bootstrap_token_ttl_hours: 24,
  session_idle_timeout_seconds: 1800,
  legacy_unscoped_routers_enabled: false,
  mfa_totp_enabled: true,
}

export interface AuthFieldValidation {
  username?: string
  fullName?: string
  email?: string
  password?: string
  confirmPassword?: string
  bootstrapToken?: string
}

export function validateBootstrapFields(
  input: {
    username: string
    fullName: string
    email?: string
    password: string
    confirmPassword?: string
    bootstrapToken?: string
    bootstrapTokenRequired?: boolean
  },
  policy: AuthPolicy = DEFAULT_AUTH_POLICY,
): AuthFieldValidation {
  const errors: AuthFieldValidation = {}
  const username = input.username.trim()
  const fullName = input.fullName.trim()
  const email = (input.email || '').trim()
  const token = (input.bootstrapToken || '').trim()

  if (!username) {
    errors.username = 'Informe o nome de usuário.'
  } else if (username.length < policy.username_min_length || username.length > policy.username_max_length) {
    errors.username = `O usuário deve ter entre ${policy.username_min_length} e ${policy.username_max_length} caracteres.`
  }
  if (!fullName) {
    errors.fullName = 'Informe o nome completo.'
  } else if (fullName.length < policy.full_name_min_length || fullName.length > policy.full_name_max_length) {
    errors.fullName = `O nome completo deve ter entre ${policy.full_name_min_length} e ${policy.full_name_max_length} caracteres.`
  }
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    errors.email = 'Informe um e-mail válido ou deixe o campo vazio.'
  }
  if (!input.password) {
    errors.password = 'Informe a senha.'
  } else if (input.password.length < policy.password_min_length) {
    errors.password = `A senha deve conter no mínimo ${policy.password_min_length} caracteres.`
  } else if (input.password.length > policy.password_max_length) {
    errors.password = `A senha excede o limite máximo de ${policy.password_max_length} caracteres.`
  } else if (new Set(input.password).size < 4) {
    errors.password = 'A senha é muito repetitiva.'
  } else if (username.length >= 4 && input.password.toLowerCase().includes(username.toLowerCase())) {
    errors.password = 'A senha não deve conter o nome de usuário.'
  }
  if (input.confirmPassword !== undefined && input.password !== input.confirmPassword) {
    errors.confirmPassword = 'A confirmação da senha não confere.'
  }
  if (input.bootstrapTokenRequired && !token) {
    errors.bootstrapToken = 'Informe o token de bootstrap configurado na instalação.'
  }
  return errors
}

export function validateNewPassword(
  newPassword: string,
  confirmPassword: string,
  username?: string,
  policy: AuthPolicy = DEFAULT_AUTH_POLICY,
): string | null {
  if (!newPassword) return 'Informe a nova senha.'
  if (newPassword.length < policy.password_min_length) {
    return `A nova senha deve conter no mínimo ${policy.password_min_length} caracteres.`
  }
  if (newPassword.length > policy.password_max_length) {
    return `A nova senha excede o limite máximo de ${policy.password_max_length} caracteres.`
  }
  if (new Set(newPassword).size < 4) return 'A nova senha é muito repetitiva.'
  if (username && username.trim().length >= 4 && newPassword.toLowerCase().includes(username.trim().toLowerCase())) {
    return 'A nova senha não deve conter o nome de usuário.'
  }
  if (newPassword !== confirmPassword) return 'A confirmação da nova senha não confere.'
  return null
}

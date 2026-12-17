import { describe, it, expect } from 'vitest'
import { validateBootstrapFields, validateNewPassword, DEFAULT_AUTH_POLICY } from './auth-policy'

describe('auth-policy (espelha PasswordService do backend)', () => {
  it('exige senha mínima de 15 caracteres', () => {
    const errors = validateBootstrapFields({
      username: 'admin',
      fullName: 'Administrador',
      password: 'curta',
      confirmPassword: 'curta',
    })
    expect(errors.password).toContain('15')
  })

  it('rejeita senha repetitiva, com nome de usuário ou confirmação divergente', () => {
    expect(
      validateBootstrapFields({
        username: 'admin',
        fullName: 'Administrador',
        password: 'aaaaaaaaaaaaaaaa',
        confirmPassword: 'aaaaaaaaaaaaaaaa',
      }).password,
    ).toBeDefined()
    expect(
      validateBootstrapFields({
        username: 'operador',
        fullName: 'Operador',
        password: 'OperadorSenhaSegura2026!',
        confirmPassword: 'OperadorSenhaSegura2026!',
      }).password,
    ).toContain('nome de usuário')
    expect(
      validateBootstrapFields({
        username: 'admin',
        fullName: 'Administrador',
        password: 'FrAseSuperSegura2026!',
        confirmPassword: 'OutraFraseSegura2026!',
      }).confirmPassword,
    ).toContain('confirmação')
  })

  it('valida limites de usuário, nome, e-mail e token de bootstrap', () => {
    const errors = validateBootstrapFields({
      username: 'ab',
      fullName: 'X',
      email: 'invalido',
      password: 'FrAseSuperSegura2026!',
      confirmPassword: 'FrAseSuperSegura2026!',
      bootstrapToken: '',
      bootstrapTokenRequired: true,
    })
    expect(errors.username).toBeDefined()
    expect(errors.fullName).toBeDefined()
    expect(errors.email).toBeDefined()
    expect(errors.bootstrapToken).toBeDefined()
  })

  it('aceita dados válidos e retorna sem erros', () => {
    const errors = validateBootstrapFields({
      username: 'admin',
      fullName: 'Administrador do Sistema',
      email: 'admin@example.com',
      password: 'FrAseSuperSegura2026!',
      confirmPassword: 'FrAseSuperSegura2026!',
      bootstrapToken: 'token',
      bootstrapTokenRequired: true,
    })
    expect(errors).toEqual({})
  })

  it('validateNewPassword cobre política e confirmação', () => {
    expect(validateNewPassword('curta', 'curta')).toContain(String(DEFAULT_AUTH_POLICY.password_min_length))
    expect(validateNewPassword('FrAseSuperSegura2026!', 'FrAseSuperSegura2026!', 'operador')).toBeNull()
    expect(validateNewPassword('OperadorSegura2026!', 'OperadorSegura2026!', 'operador')).toContain('nome de usuário')
  })
})

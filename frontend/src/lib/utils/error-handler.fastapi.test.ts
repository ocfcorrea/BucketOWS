import { describe, expect, it } from 'vitest'
import { formatApiError, normalizeApiDetail, getApiErrorMessage } from './error-handler'

const t = (key: string) => `t:${key}`

describe('tratamento seguro de erros FastAPI (422, 400–504)', () => {
  it('normaliza detail em array de erros Pydantic sem renderizar objeto', () => {
    const detail = [
      { loc: ['body', 'password'], msg: 'String should have at least 15 characters', type: 'string_too_short', input: 'curta' },
      { loc: ['body', 'username'], msg: 'Field required', type: 'missing' },
    ]
    const normalized = normalizeApiDetail(detail)
    expect(typeof normalized).toBe('string')
    expect(normalized).toContain('password')
    expect(normalized).toContain('username')
    // Não ecoa o valor sensível
    expect(normalized).not.toContain('curta')
    expect(normalized).not.toContain('[object Object]')
  })

  it('extrai mensagem de detail objeto', () => {
    expect(normalizeApiDetail({ message: 'Arquivo rejeitado pelo antivírus.' })).toBe(
      'Arquivo rejeitado pelo antivírus.',
    )
    expect(normalizeApiDetail({ validation_errors: [{ field: 'senha', message: 'senha: curta.' }] })).toBe(
      'senha: curta.',
    )
    expect(normalizeApiDetail({ foo: 'bar' })).toBeNull()
  })

  it('nunca retorna [object Object] para Axios error com detail objeto', () => {
    const axiosLikeError = {
      isAxiosError: true,
      response: {
        status: 422,
        data: { detail: [{ loc: ['body', 'password'], msg: 'too short', type: 'string_too_short' }] },
      },
      message: 'Request failed with status code 422',
    }
    const msg = formatApiError(axiosLikeError)
    expect(typeof msg).toBe('string')
    expect(msg).not.toBe('[object Object]')
    expect(msg).toContain('password')
  })

  it('classifica códigos HTTP sem detail em mensagens amigáveis', () => {
    expect(formatApiError({ response: { status: 401, data: {} } })).toContain('autenticada')
    expect(formatApiError({ response: { status: 403, data: {} } })).toContain('Acesso negado')
    expect(formatApiError({ response: { status: 413, data: {} } })).toContain('tamanho máximo')
    expect(formatApiError({ response: { status: 503, data: {} } })).toContain('indisponível')
    expect(formatApiError({ response: { status: 504, data: {} } })).toContain('Tempo limite')
  })

  it('getApiErrorMessage retorna string para detail array sem mapear chave', () => {
    const err = {
      response: { status: 422, data: { detail: [{ loc: ['body', 'full_name'], msg: 'required' }] } },
    }
    const msg = getApiErrorMessage(err, t, 'common.error')
    expect(typeof msg).toBe('string')
    expect(msg).not.toContain('t:common.error')
    expect(msg).toContain('full_name')
  })
})

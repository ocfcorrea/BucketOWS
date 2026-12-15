import { describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'
import { proxy } from '../proxy'
import { useAuthStore } from './stores/auth-store'
import apiClient from './api/client'
import { searchApi } from './api/search'
import { chatApi } from './api/chat'
import { sourceChatApi } from './api/source-chat'

describe('RG05.2 contratos frontend', () => {
  it('CSP connect-src inclui origem configurada em API_URL e preserva frame-ancestors none', () => {
    const prevApi = process.env.API_URL
    process.env.API_URL = 'https://api.bucketows.internal:5055/subpath'
    try {
      const req = new NextRequest('https://app.bucketows.internal/library')
      const res = proxy(req)
      const csp = res.headers.get('content-security-policy') || ''
      expect(csp).toContain("connect-src 'self' https://api.bucketows.internal:5055")
      expect(csp).toContain("frame-ancestors 'none'")
    } finally {
      if (prevApi === undefined) {
        delete process.env.API_URL
      } else {
        process.env.API_URL = prevApi
      }
    }
  })

  it('authGeneration descarta resposta atrasada de /auth/me após syncLogout/logout', async () => {
    let resolveMe!: (value: Response) => void
    const mePromise = new Promise<Response>((resolve) => {
      resolveMe = resolve
    })
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (String(url).includes('/api/v1/auth/me')) {
        return mePromise
      }
      return Promise.resolve(new Response(JSON.stringify({ apiUrl: '' }), { status: 200 }))
    })
    vi.stubGlobal('fetch', fetchMock)
    useAuthStore.setState({
      isAuthenticated: false,
      isCheckingAuth: false,
      lastAuthCheck: null,
      user: null,
      permissions: [],
    })
    try {
      const pendingCheck = useAuthStore.getState().checkAuth()
      await Promise.resolve()
      // Logout ocorre enquanto /api/v1/auth/me está em voo
      useAuthStore.getState().invalidateAuthGeneration()
      resolveMe(
        new Response(
          JSON.stringify({
            user: { id: 'user:1', username: 'tardio', full_name: 'Tardio' },
            permissions: ['libraries:read'],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        )
      )
      const result = await pendingCheck
      expect(result).toBe(false)
      expect(useAuthStore.getState().isAuthenticated).toBe(false)
      expect(useAuthStore.getState().user).toBeNull()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('searchApi adapta hits->results, limita limit<=50 e askKnowledgeBase reutiliza/aborta corretamente', async () => {
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      data: {
        total: 1,
        embedding_used: true,
        hits: [
          {
            chunk_id: 'extracted_chunk:1',
            document_id: 'document:1',
            document_title: 'Doc RAG',
            content: 'Trecho recuperado',
            score: 0.91,
            lexical_score: 0.5,
            vector_score: 0.9,
          },
        ],
      },
    })
    try {
      const res = await searchApi.search({
        query: 'teste',
        type: 'text',
        notebook_ids: ['library:1'],
        limit: 250,
        search_sources: true,
        search_notes: false,
        minimum_score: 0,
      })
      expect(postSpy).toHaveBeenCalledWith('/v1/search', {
        query: 'teste',
        library_ids: ['library:1'],
        limit: 50,
      })
      expect(res.total_count).toBe(1)
      expect(res.results).toHaveLength(1)
      expect(res.results[0].parent_id).toBe('document:1')
      expect(res.results[0].matches).toEqual(['Trecho recuperado'])

      // AbortSignal já cancelado não cria sessão nem abre fetch
      const ac = new AbortController()
      ac.abort()
      await expect(
        searchApi.askKnowledgeBase(
          {
            question: 'Abortada?',
            notebook_ids: ['library:1'],
            strategy_model: '',
            answer_model: '',
            final_answer_model: '',
          },
          ac.signal
        )
      ).rejects.toThrow()
      expect(postSpy).toHaveBeenCalledTimes(1)
    } finally {
      postSpy.mockRestore()
    }
  })

  it('chatApi e sourceChatApi usam exclusivamente /v1/chats e payload question', async () => {
    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (url: string) => {
      if (url === '/v1/chats') {
        return {
          data: [
            {
              id: 'chat_session:lib1',
              title: 'Sessão Lib',
              scope_library_ids: ['library:1'],
              scope_document_ids: ['document:9'],
            },
          ],
        }
      }
      return {
        data: [
          { id: 'chat_message:1', role: 'user', content: 'Oi' },
          { id: 'chat_message:2', role: 'assistant', content: 'Olá!' },
        ],
      }
    })
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      data: { id: 'chat_session:new', title: 'Nova', scope_library_ids: ['library:2'] },
    })

    try {
      const libs = await chatApi.listSessions('library:1')
      expect(libs).toHaveLength(1)
      expect(libs[0].notebook_id).toBe('library:1')

      const created = await chatApi.createSession({ notebook_id: 'library:2', title: 'Nova' })
      expect(created.id).toBe('chat_session:new')
      expect(postSpy).toHaveBeenCalledWith('/v1/chats', {
        title: 'Nova',
        library_ids: ['library:2'],
        mode: 'library_only',
      })

      const srcSessions = await sourceChatApi.listSessions('document:9')
      expect(srcSessions).toHaveLength(1)
      const srcWithMsgs = await sourceChatApi.getSession('document:9', 'chat_session:lib1')
      expect(srcWithMsgs.messages.map((m) => m.type)).toEqual(['human', 'ai'])
    } finally {
      getSpy.mockRestore()
      postSpy.mockRestore()
    }
  })

  it('proxy remove cabeçalhos internos de backup e força x-bucketows-via-web-proxy=1 em /api/*', () => {
    const req = new NextRequest('https://app.bucketows.internal/api/v1/libraries', {
      headers: {
        'x-bucketows-via-web-proxy': '0',
        'x-backup-coord-token': 'forjado',
        'x-backup-owner-token': 'forjado',
        'x-backup-fencing-token': '99',
        'x-forwarded-for': '198.51.100.33',
      },
    })
    const res = proxy(req)
    expect(res.status).toBe(200)
    expect(res.headers.get('x-middleware-request-x-bucketows-via-web-proxy')).toBe('1')
    expect(res.headers.get('x-middleware-request-x-backup-coord-token')).toBeNull()
    expect(res.headers.get('x-middleware-request-x-backup-owner-token')).toBeNull()
    expect(res.headers.get('x-middleware-request-x-backup-fencing-token')).toBeNull()
    expect(res.headers.get('x-middleware-request-x-forwarded-for')).toBe('198.51.100.33')
  })
})

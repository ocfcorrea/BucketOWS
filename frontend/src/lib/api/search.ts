import apiClient from './client'
import { getCsrfToken } from '@/lib/auth-token'
import { SearchRequest, SearchResponse, SearchResult, AskRequest } from '@/lib/types/search'

interface V1SearchHit {
  chunk_id: string
  document_id: string
  document_version_id?: string
  library_id?: string
  document_title: string
  content: string
  score: number
  lexical_score?: number
  vector_score?: number
  classification?: string
}

interface V1SearchResponse {
  total: number
  embedding_used: boolean
  hits: V1SearchHit[]
}

export const searchApi = {
  // Standard search (API v1 isolada com adaptação de contrato hits -> results)
  search: async (params: SearchRequest): Promise<SearchResponse> => {
    const safeLimit = Math.min(50, Math.max(1, Math.trunc(params.limit || 20)))
    const v1Payload = {
      query: params.query,
      library_ids: params.notebook_ids && params.notebook_ids.length > 0 ? params.notebook_ids : undefined,
      limit: safeLimit,
    }
    const response = await apiClient.post<V1SearchResponse | SearchResponse>('/v1/search', v1Payload)
    const raw = response.data
    if (!('results' in raw) && 'hits' in raw && Array.isArray(raw.hits)) {
      const results: SearchResult[] = raw.hits.map((h) => ({
        id: h.chunk_id,
        title: h.document_title || 'Sem título',
        parent_id: h.document_id,
        final_score: h.score ?? 0,
        relevance: h.lexical_score ?? h.score ?? 0,
        similarity: h.vector_score ?? h.score ?? 0,
        score: h.score ?? 0,
        matches: h.content ? [h.content] : [],
        type: 'source',
        source_type: 'document',
        created: '',
        updated: '',
      }))
      return {
        results,
        total_count: raw.total ?? results.length,
        search_type: params.type || 'text',
        hits: raw.hits as unknown as Array<Record<string, unknown>>,
        total: raw.total,
        embedding_used: raw.embedding_used,
      }
    }
    return raw as SearchResponse
  },

  // Pergunta com streaming via sessão v1 (preservando escopo e sinal de cancelamento)
  askKnowledgeBase: async (
    params: AskRequest & { session_id?: string; onSessionCreated?: (id: string) => void },
    signal?: AbortSignal,
  ) => {
    if (signal?.aborted) {
      throw new DOMException('Aborted', 'AbortError')
    }
    const csrf = getCsrfToken()
    let sessionId = params.session_id
    if (!sessionId) {
      const sessResp = await apiClient.post<{ id: string }>(
        '/v1/chats',
        {
          title: (params.question || 'Consulta RAG').slice(0, 80),
          library_ids:
            params.notebook_ids && params.notebook_ids.length > 0 ? params.notebook_ids : undefined,
          mode: 'library_only',
        },
        { signal },
      )
      sessionId = sessResp.data.id
      params.onSessionCreated?.(sessionId)
    }

    if (signal?.aborted) {
      throw new DOMException('Aborted', 'AbortError')
    }

    const selectedModel = params.final_answer_model || params.answer_model || undefined
    const response = await fetch('/api/v1/chats/execute/stream', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
      },
      body: JSON.stringify({
        session_id: sessionId,
        question: params.question,
        ...(selectedModel ? { model: selectedModel } : {}),
      }),
      signal,
    })

    if (!response.ok) {
      let errorMessage = `HTTP error! status: ${response.status}`
      try {
        const errorData = await response.json()
        errorMessage = errorData.detail || errorData.message || errorMessage
      } catch {
        errorMessage = response.statusText || errorMessage
      }
      throw new Error(errorMessage)
    }

    if (!response.body) {
      throw new Error('No response body received')
    }

    return response.body
  },
}

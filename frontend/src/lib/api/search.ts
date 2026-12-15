import apiClient from './client'
import { getCsrfToken } from '@/lib/auth-token'
import { SearchRequest, SearchResponse, AskRequest } from '@/lib/types/search'

export const searchApi = {
  // Standard search (API v1 isolada)
  search: async (params: SearchRequest) => {
    const response = await apiClient.post<SearchResponse>('/v1/search', params)
    return response.data
  },

  // Pergunta com streaming via sessão v1
  askKnowledgeBase: async (params: AskRequest & { session_id?: string }, signal?: AbortSignal) => {
    const csrf = getCsrfToken()
    let sessionId = params.session_id
    if (!sessionId) {
      const sessResp = await apiClient.post<{ id: string }>('/v1/chats', {
        title: (params.question || 'Consulta RAG').slice(0, 80),
        mode: 'library_only',
      })
      sessionId = sessResp.data.id
    }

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
      }),
      signal
    })

    if (!response.ok) {
      // Try to extract error message from response
      let errorMessage = `HTTP error! status: ${response.status}`
      try {
        const errorData = await response.json()
        errorMessage = errorData.detail || errorData.message || errorMessage
      } catch {
        // If response isn't JSON, use status text
        errorMessage = response.statusText || errorMessage
      }
      throw new Error(errorMessage)
    }

    if (!response.body) {
      throw new Error('No response body received')
    }

    return response.body
  }
}

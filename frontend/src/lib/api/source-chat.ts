import apiClient from './client'
import { getCsrfToken } from '@/lib/auth-token'
import {
  SourceChatSession,
  SourceChatSessionWithMessages,
  SourceChatMessage,
  CreateSourceChatSessionRequest,
  UpdateSourceChatSessionRequest,
  SendMessageRequest,
} from '@/lib/types/api'

interface V1ChatSession {
  id: string
  title: string
  scope_document_ids?: string[]
  model_id?: string | null
  created_at?: string
  updated_at?: string
}

interface V1ChatMessage {
  id: string
  role: 'user' | 'assistant'
  content: string
  created_at?: string
}

function mapV1SourceSession(s: V1ChatSession, sourceIdFallback: string): SourceChatSession {
  const nowIso = new Date().toISOString()
  return {
    id: s.id,
    title: s.title,
    source_id: s.scope_document_ids?.[0] || sourceIdFallback,
    created: s.created_at || nowIso,
    updated: s.updated_at || s.created_at || nowIso,
    model_override: s.model_id ?? undefined,
  }
}

export const sourceChatApi = {
  // Session management unificado na API v1 (`bucket_chat_session`) vinculada ao documento
  createSession: async (sourceId: string, data: Omit<CreateSourceChatSessionRequest, 'source_id'>) => {
    const response = await apiClient.post<V1ChatSession>('/v1/chats', {
      title: data.title || 'Nova conversa do documento',
      document_ids: [sourceId],
      mode: 'library_only',
    })
    return mapV1SourceSession(response.data, sourceId)
  },

  listSessions: async (sourceId: string) => {
    const response = await apiClient.get<V1ChatSession[]>('/v1/chats')
    return response.data
      .filter((s) => (s.scope_document_ids || []).includes(sourceId))
      .map((s) => mapV1SourceSession(s, sourceId))
  },

  getSession: async (sourceId: string, sessionId: string): Promise<SourceChatSessionWithMessages> => {
    const [sessionsResp, msgsResp] = await Promise.all([
      apiClient.get<V1ChatSession[]>('/v1/chats'),
      apiClient.get<V1ChatMessage[]>(`/v1/chats/${encodeURIComponent(sessionId)}/messages`),
    ])
    const found = sessionsResp.data.find((s) => s.id === sessionId)
    const base = found
      ? mapV1SourceSession(found, sourceId)
      : {
          id: sessionId,
          title: 'Conversa',
          source_id: sourceId,
          created: new Date().toISOString(),
          updated: new Date().toISOString(),
        }
    const messages: SourceChatMessage[] = msgsResp.data.map((m) => ({
      id: m.id,
      type: m.role === 'user' ? 'human' : 'ai',
      content: m.content,
      timestamp: m.created_at,
    }))
    return { ...base, messages }
  },

  updateSession: async (_sourceId: string, _sessionId: string, _data: UpdateSourceChatSessionRequest) => {
    throw new Error('Atualização direta de sessão de chat legada foi substituída pelas sessões v1.')
  },

  deleteSession: async (_sourceId: string, _sessionId: string) => {
    throw new Error('Exclusão direta de sessão de chat legada não está disponível em /api/v1/chats.')
  },

  // Messaging with streaming (via API v1 isolada)
  sendMessage: async (
    _sourceId: string,
    sessionId: string,
    data: SendMessageRequest,
    signal?: AbortSignal,
  ) => {
    const csrf = getCsrfToken()
    const response = await fetch('/api/v1/chats/execute/stream', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
      },
      body: JSON.stringify({
        session_id: sessionId,
        question: data.message,
        ...(data.model_override ? { model: data.model_override } : {}),
      }),
      signal,
    })
    if (!response.ok) {
      let detail = `HTTP error! status: ${response.status}`
      try {
        const body = await response.json()
        detail = body.detail || body.message || detail
      } catch {
        // mantém status HTTP
      }
      throw new Error(detail)
    }
    return response.body
  },
}

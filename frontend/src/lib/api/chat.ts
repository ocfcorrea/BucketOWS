import apiClient from './client'
import { getCsrfToken } from '@/lib/auth-token'
import {
  NotebookChatSession,
  NotebookChatSessionWithMessages,
  CreateNotebookChatSessionRequest,
  UpdateNotebookChatSessionRequest,
  SendNotebookChatMessageRequest,
  NotebookChatMessage,
  BuildContextRequest,
  BuildContextResponse,
} from '@/lib/types/api'

interface V1ChatSession {
  id: string
  title: string
  scope_library_ids?: string[]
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

/** Non-2xx answer from the streaming endpoint, with the backend's reason. */
export class ChatStreamError extends Error {
  status: number
  code?: string
  suffixCode?: string

  constructor(status: number, detail?: string, code?: string, suffixCode?: string) {
    super(detail || '')
    this.name = 'ChatStreamError'
    this.status = status
    this.code = code
    this.suffixCode = suffixCode
  }
}

function mapV1Session(s: V1ChatSession, notebookIdFallback = ''): NotebookChatSession {
  const nowIso = new Date().toISOString()
  return {
    id: s.id,
    title: s.title,
    notebook_id: s.scope_library_ids?.[0] || notebookIdFallback,
    created: s.created_at || nowIso,
    updated: s.updated_at || s.created_at || nowIso,
    model_override: s.model_id ?? null,
  }
}

export const chatApi = {
  // Session management (unificado integralmente em /api/v1/chats)
  listSessions: async (notebookId: string) => {
    const response = await apiClient.get<V1ChatSession[]>('/v1/chats')
    return response.data
      .filter((s) => !notebookId || (s.scope_library_ids || []).includes(notebookId))
      .map((s) => mapV1Session(s, notebookId))
  },

  createSession: async (data: CreateNotebookChatSessionRequest) => {
    const response = await apiClient.post<V1ChatSession>('/v1/chats', {
      title: data.title || 'Nova conversa',
      library_ids: data.notebook_id ? [data.notebook_id] : undefined,
      mode: 'library_only',
    })
    return mapV1Session(response.data, data.notebook_id)
  },

  getSession: async (sessionId: string): Promise<NotebookChatSessionWithMessages> => {
    const [sessionsResp, msgsResp] = await Promise.all([
      apiClient.get<V1ChatSession[]>('/v1/chats'),
      apiClient.get<V1ChatMessage[]>(`/v1/chats/${encodeURIComponent(sessionId)}/messages`),
    ])
    const found = sessionsResp.data.find((s) => s.id === sessionId)
    const base = found
      ? mapV1Session(found)
      : {
          id: sessionId,
          title: 'Conversa',
          notebook_id: '',
          created: new Date().toISOString(),
          updated: new Date().toISOString(),
        }
    const messages: NotebookChatMessage[] = msgsResp.data.map((m) => ({
      id: m.id,
      type: m.role === 'user' ? 'human' : 'ai',
      content: m.content,
      timestamp: m.created_at,
    }))
    return { ...base, messages }
  },

  updateSession: async (sessionId: string, _data: UpdateNotebookChatSessionRequest) => {
    void sessionId
    throw new Error('Atualização direta de sessão de chat legada foi substituída pelas sessões v1.')
  },

  deleteSession: async (sessionId: string) => {
    void sessionId
    throw new Error('Exclusão direta de sessão de chat legada não está disponível em /api/v1/chats.')
  },

  // Messaging (síncrono via API v1)
  sendMessage: async (data: SendNotebookChatMessageRequest) => {
    const response = await apiClient.post<{
      user_message: V1ChatMessage
      assistant_message: V1ChatMessage
    }>('/v1/chats/execute', {
      session_id: data.session_id,
      question: data.message,
      ...(data.model_override ? { model: data.model_override } : {}),
    })
    const messages: NotebookChatMessage[] = [
      {
        id: response.data.user_message.id,
        type: 'human',
        content: response.data.user_message.content,
        timestamp: response.data.user_message.created_at,
      },
      {
        id: response.data.assistant_message.id,
        type: 'ai',
        content: response.data.assistant_message.content,
        timestamp: response.data.assistant_message.created_at,
      },
    ]
    return {
      session_id: data.session_id,
      messages,
    }
  },

  // Contexto RAG passa a ser montado exclusivamente no backend em /api/v1
  buildContext: async (_data: BuildContextRequest): Promise<BuildContextResponse> => {
    void _data
    return { context: { sources: [], notes: [] }, token_count: 0, char_count: 0 }
  },

  /**
   * Streaming variant of `sendMessage` alinhado ao contrato `/api/v1/chats/execute/stream`.
   */
  sendMessageStream: async (
    data: SendNotebookChatMessageRequest,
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
        session_id: data.session_id,
        question: data.message,
        ...(data.model_override ? { model: data.model_override } : {}),
      }),
      signal,
    })

    if (!response.ok) {
      let detail: string | undefined
      try {
        const body = await response.json()
        if (typeof body?.detail === 'string') detail = body.detail
        else if (typeof body?.message === 'string') detail = body.message
      } catch {
        detail = response.statusText || undefined
      }
      throw new ChatStreamError(response.status, detail)
    }

    if (!response.body) {
      throw new ChatStreamError(response.status)
    }

    return response.body
  },
}

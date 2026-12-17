import { isAxiosError } from 'axios'

/**
 * Returns true when the error is an HTTP 404 response, i.e. the requested
 * item was deleted or never existed (as opposed to a transient failure).
 */
export function isNotFoundError(error: unknown): boolean {
  return isAxiosError(error) && error.response?.status === 404
}

/**
 * Utility to map backend English error messages to i18n keys.
 */
export const ERROR_MAP: Record<string, string> = {
  "Notebook not found": "apiErrors.notebookNotFound",
  "Source not found": "apiErrors.sourceNotFound",
  "Transformation not found": "apiErrors.transformationNotFound",
  "File upload failed": "apiErrors.fileUploadFailed",
  "URL is required for link type": "apiErrors.urlRequired",
  "Content is required for text type": "apiErrors.contentRequired",
  "Invalid source type": "apiErrors.invalidSourceType",
  "Processing failed": "apiErrors.processingFailed",
  "Failed to queue processing": "apiErrors.failedToQueue",
  "sort_by must be one of: type, title, created, updated, insights_count, embedded": "apiErrors.invalidSortBy",
  "sort_order must be 'asc' or 'desc'": "apiErrors.invalidSortOrder",
  "Access to file denied": "apiErrors.accessDenied",
  "File not found on server": "apiErrors.fileNotFoundOnServer",
  "Missing authorization": "apiErrors.unauthorized",
  "Invalid password": "apiErrors.invalidPassword",
  "Invalid authorization header format": "apiErrors.unauthorized",
  "Missing authorization header": "apiErrors.unauthorized",
  "Vector search requires an embedding model": "apiErrors.embeddingModelRequired",
  "Ask feature requires an embedding model": "apiErrors.embeddingModelRequired",
  "Strategy model": "apiErrors.strategyModelNotFound",
  "Answer model": "apiErrors.answerModelNotFound",
  "Final answer model": "apiErrors.finalAnswerModelNotFound",
  "No answer generated": "apiErrors.noAnswerGenerated",
  "Source has no text content": "apiErrors.sourceHasNoText",
  "There is no text content to transform": "apiErrors.sourceHasNoText",
}



const GENERIC_ERROR_MESSAGES: Record<number, string> = {
  400: 'Requisição inválida.',
  401: 'Sessão expirada ou não autenticada. Faça login novamente.',
  403: 'Acesso negado ou permissão insuficiente.',
  404: 'Recurso não encontrado.',
  409: 'Conflito ao aplicar a operação. Recarregue e tente novamente.',
  413: 'Conteúdo ou arquivo excede o tamanho máximo permitido.',
  422: 'Dados inválidos na requisição.',
  429: 'Muitas tentativas. Aguarde e tente novamente.',
  500: 'Erro interno do servidor.',
  502: 'Serviço indisponível no momento.',
  503: 'Operação temporariamente indisponível.',
  504: 'Tempo limite excedido no servidor.',
}

/**
 * Converte `detail` do FastAPI (string, objeto ou array) em texto legível,
 * sem renderizar objetos diretamente no React nem expor `input`/`ctx`.
 */
export function normalizeApiDetail(detail: unknown): string | null {
  if (typeof detail === 'string') {
    const trimmed = detail.trim()
    return trimmed || null
  }
  if (Array.isArray(detail)) {
    const parts: string[] = []
    for (const item of detail) {
      if (typeof item === 'string') {
        if (item.trim()) parts.push(item.trim())
        continue
      }
      if (item && typeof item === 'object') {
        const rec = item as Record<string, unknown>
        const loc = Array.isArray(rec.loc) ? rec.loc.filter((p) => typeof p === 'string' && p !== 'body') : []
        const field = loc.length > 0 ? loc[loc.length - 1] : typeof rec.field === 'string' ? rec.field : null
        const rawMsg = typeof rec.message === 'string' ? rec.message : typeof rec.msg === 'string' ? rec.msg : null
        if (field && rawMsg) {
          // Evita repetir o rótulo quando a mensagem sanitizada do backend já o inclui.
          const prefix = `${field}: `
          parts.push(rawMsg.startsWith(prefix) ? rawMsg : `${field}: ${rawMsg}`)
        } else if (rawMsg) {
          parts.push(rawMsg)
        }
      }
    }
    if (parts.length > 0) return parts.join(' ')
    return null
  }
  if (detail && typeof detail === 'object') {
    const rec = detail as Record<string, unknown>
    if (typeof rec.message === 'string' && rec.message.trim()) return rec.message.trim()
    if (typeof rec.reason === 'string' && rec.reason.trim()) return rec.reason.trim()
    if (typeof rec.error === 'string' && rec.error.trim()) return rec.error.trim()
    if (typeof rec.detail === 'string' && rec.detail.trim()) return rec.detail.trim()
    if (Array.isArray(rec.validation_errors)) {
      return normalizeApiDetail(rec.validation_errors)
    }
    return null
  }
  return null
}

/**
 * Translates a backend error message using the ERROR_MAP.
 * If no mapping exists, returns the fallback key or generic error key.
 */
export function getApiErrorKey(errorOrMessage: unknown, fallbackKey?: string): string {
  const message = formatApiError(errorOrMessage);

  if (!message) return fallbackKey || "apiErrors.genericError";

  if (ERROR_MAP[message]) return ERROR_MAP[message];

  for (const [key, value] of Object.entries(ERROR_MAP)) {
    if (message.startsWith(key)) return value;
  }

  return fallbackKey || "apiErrors.genericError";
}

/**
 * Extracts the error message, looks up i18n mapping, and falls back to the
 * backend-provided message or HTTP-status friendly fallback.
 */
export function getApiErrorMessage(
  errorOrMessage: unknown,
  t: (key: string) => string,
  fallbackKey?: string
): string {
  const status = extractStatus(errorOrMessage);
  const message = formatApiError(errorOrMessage);
  if (!message) {
    if (status && GENERIC_ERROR_MESSAGES[status]) return GENERIC_ERROR_MESSAGES[status];
    return fallbackKey ? t(fallbackKey) : t("apiErrors.genericError");
  }

  if (ERROR_MAP[message]) return t(ERROR_MAP[message]);

  for (const [key, value] of Object.entries(ERROR_MAP)) {
    if (message.startsWith(key)) return t(value);
  }

  return message;
}

function extractStatus(error: unknown): number | null {
  const err = error as { response?: { status?: unknown }, status?: unknown } | null;
  const raw = err?.response?.status ?? err?.status;
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : null;
}

/**
 * Formats a raw error from the API (Axios/fetch/Error/detail array/object)
 * into a safe user-facing string. Never returns "[object Object]".
 */
export function formatApiError(error: unknown): string {
  if (error === null || error === undefined) return '';
  if (typeof error === 'string') return error.trim();

  if (error instanceof Error) {
    const anyErr = error as Error & {
      response?: { status?: number; data?: { detail?: unknown; message?: unknown } };
      status?: number;
      detail?: unknown;
    };
    const detail = normalizeApiDetail(anyErr.response?.data?.detail);
    if (detail) return detail;
    const bodyMessage = normalizeApiDetail(anyErr.response?.data?.message);
    if (bodyMessage) return bodyMessage;
    const directDetail = normalizeApiDetail(anyErr.detail);
    if (directDetail) return directDetail;
    const status = anyErr.response?.status ?? anyErr.status;
    if (typeof status === 'number' && GENERIC_ERROR_MESSAGES[status]) {
      return GENERIC_ERROR_MESSAGES[status];
    }
    if (error.message && error.message !== '[object Object]') return error.message;
    return 'Não foi possível completar a operação.';
  }

  if (typeof error === 'object') {
    const rec = error as {
      response?: { status?: number; data?: { detail?: unknown; message?: unknown } };
      status?: number;
      detail?: unknown;
      message?: unknown;
      validation_errors?: unknown;
    };
    const candidates = [
      rec.response?.data?.detail,
      rec.response?.data?.message,
      rec.detail,
      rec.validation_errors,
      rec.message,
    ];
    for (const candidate of candidates) {
      const normalized = normalizeApiDetail(candidate);
      if (normalized) return normalized;
    }
    const status = rec.response?.status ?? rec.status;
    if (typeof status === 'number' && GENERIC_ERROR_MESSAGES[status]) {
      return GENERIC_ERROR_MESSAGES[status];
    }
  }

  return 'Não foi possível completar a operação.';
}

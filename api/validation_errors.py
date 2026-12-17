"""Tratamento seguro de erros de validação FastAPI/Pydantic.

Respostas HTTP 422 nunca devem ecoar ``input``, ``ctx`` ou valores sensíveis
(senhas, tokens, segredos, cookies, chaves). O frontend também precisa receber
``detail`` sempre como string legível para evitar erros React ao renderizar
arrays/objetos.
"""

from __future__ import annotations

from typing import Any, Mapping

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

_VALIDATION_FIELD_MESSAGES: dict[str, str] = {
    "missing": "campo obrigatório ausente",
    "string_too_short": "texto abaixo do tamanho mínimo permitido",
    "string_too_long": "texto acima do tamanho máximo permitido",
    "string_type": "valor deve ser texto",
    "int_parsing": "valor deve ser número inteiro",
    "int_type": "valor deve ser número inteiro",
    "bool_parsing": "valor deve ser booleano",
    "list_type": "valor deve ser uma lista",
    "dict_type": "valor deve ser um objeto",
    "enum": "valor não pertence às opções permitidas",
    "literal_error": "valor não pertence às opções permitidas",
    "value_error": "valor inválido",
    "too_long": "quantidade de itens acima do limite permitido",
    "too_short": "quantidade de itens abaixo do mínimo permitido",
}

_FIELD_LABELS: dict[str, str] = {
    "username": "usuário",
    "full_name": "nome completo",
    "password": "senha",
    "current_password": "senha atual",
    "new_password": "nova senha",
    "bootstrap_token": "token de bootstrap",
    "totp_code": "código MFA/TOTP",
    "email": "e-mail",
    "token": "token",
    "client_secret": "segredo do cliente",
    "title": "título",
    "name": "nome",
    "description": "descrição",
    "content": "conteúdo",
    "query": "consulta",
    "question": "pergunta",
    "filename": "nome do arquivo",
    "library_id": "biblioteca",
    "folder_id": "pasta",
    "document_id": "documento",
    "session_id": "sessão",
    "url": "URL",
}

def _field_label(field: str) -> str:
    leaf = field.split(".")[-1] if field else "campo"
    return _FIELD_LABELS.get(leaf, leaf.replace("_", " ") or "campo")


def _safe_validation_message(err: Mapping[str, Any]) -> str:
    loc = err.get("loc") or ()
    parts = [str(p) for p in loc if str(p) not in ("body", "query", "path", "header", "cookie")]
    field = ".".join(parts)
    label = _field_label(field)
    # Nunca usar err.get("input"), err.get("ctx"), err.get("msg") cru ou url do erro.
    err_type = str(err.get("type") or "value_error")
    reason = _VALIDATION_FIELD_MESSAGES.get(err_type, "valor inválido")
    if err_type in ("string_too_short", "string_too_long"):
        raw_ctx = err.get("ctx")
        ctx: Mapping[str, Any] = raw_ctx if isinstance(raw_ctx, Mapping) else {}
        limit = ctx.get("min_length") if err_type == "string_too_short" else ctx.get("max_length")
        if isinstance(limit, int):
            reason = f"{reason} (mínimo de {limit} caracteres)" if err_type == "string_too_short" else f"{reason} (máximo de {limit} caracteres)"
    return f"{label}: {reason}."


def safe_validation_errors(errors: Any) -> list[dict[str, str]]:
    """Retorna lista sanitizada com apenas campo, motivo e tipo."""
    sanitized: list[dict[str, str]] = []
    if not isinstance(errors, (list, tuple)):
        return [{"field": "campo", "message": "campo: valor inválido.", "type": "value_error"}]
    for item in errors:
        if not isinstance(item, Mapping):
            continue
        loc = item.get("loc") or ()
        parts = [str(p) for p in loc if str(p) not in ("body", "query", "path", "header", "cookie")]
        field = ".".join(parts) or "campo"
        message = _safe_validation_message(item)
        sanitized.append(
            {
                "field": field,
                "message": message,
                "type": str(item.get("type") or "value_error"),
            }
        )
    return sanitized


def format_validation_detail(errors: Any) -> str:
    safe = safe_validation_errors(errors)
    if not safe:
        return "Dados inválidos."
    return " ".join(str(entry["message"]) for entry in safe)


def install_safe_validation_handler(app: FastAPI) -> None:
    """Instala handler global de `RequestValidationError` sem eco de input/ctx."""

    @app.exception_handler(RequestValidationError)
    async def _handle_request_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # O handler usa apenas metadados de localização/tipo; nunca copia input/ctx/msg.
        errors = getattr(exc, "errors", None)
        raw_errors = errors() if callable(errors) else []
        detail = format_validation_detail(raw_errors)
        headers = {}
        # Preserva cabeçalhos CORS já resolvidos, quando existirem no app principal.
        cors_fn = getattr(app.state, "cors_headers_for_request", None)
        if callable(cors_fn):
            try:
                headers = cors_fn(request)
            except Exception:
                headers = {}
        return JSONResponse(
            status_code=422,
            content={"detail": detail, "validation_errors": safe_validation_errors(raw_errors)},
            headers=headers,
        )

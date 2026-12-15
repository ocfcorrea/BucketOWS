"""Gateway de saída controlada (`bucketows-egress`) — nunca atua como proxy aberto."""

from __future__ import annotations

import hmac
import ipaddress
import os
from typing import Any, Dict, Optional
from urllib.parse import urlparse, urlunparse

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from open_notebook.security.egress import (
    SSRFViolationError,
    get_allowed_internal_test_hosts,
    resolve_and_validate_external_url,
)

MAX_GATEWAY_RESPONSE_BYTES = int(os.environ.get("EGRESS_MAX_RESPONSE_BYTES", str(2 * 1024 * 1024)))

DEFAULT_ALLOWED_DOMAINS = frozenset(
    {
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "openrouter.ai",
        "api.deepseek.com",
        "opencode.ai",
        "api.mistral.ai",
        "api.groq.com",
        "api.x.ai",
        "api.together.xyz",
        "api.fireworks.ai",
    }
)


class EgressForwardRequest(BaseModel):
    method: str = Field(default="POST", pattern="^(GET|POST)$")
    target_url: str
    headers: Dict[str, str] = Field(default_factory=dict)
    json_body: Optional[Dict[str, Any]] = None
    timeout_seconds: float = Field(default=60.0, ge=1.0, le=300.0)


app = FastAPI(title="BucketOWS Egress Gateway", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
async def health() -> Dict[str, str]:
    return {"status": "healthy"}


@app.post("/forward")
async def forward_request(
    payload: EgressForwardRequest,
    x_egress_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    if os.environ.get("ALLOW_EXTERNAL_AI", "false").strip().lower() != "true":
        raise HTTPException(
            status_code=403,
            detail="Comunicação externa desabilitada no gateway de saída.",
        )

    expected = os.environ.get("EGRESS_SHARED_TOKEN", "")
    if not expected or not x_egress_token or not hmac.compare_digest(x_egress_token, expected):
        raise HTTPException(status_code=401, detail="Token interno do gateway inválido.")

    allow_internal_test_hosts = get_allowed_internal_test_hosts()
    try:
        validated, pinned_ip = resolve_and_validate_external_url(
            payload.target_url,
            allow_internal_hosts=allow_internal_test_hosts or None,
            resolve_dns=True,
        )
    except SSRFViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    parsed = urlparse(validated)
    hostname = (parsed.hostname or "").lower()
    extra_allowed = {
        d.strip().lower()
        for d in os.environ.get("EGRESS_ALLOWED_DOMAINS", "").split(",")
        if d.strip()
    }
    allowed_domains = DEFAULT_ALLOWED_DOMAINS | extra_allowed | allow_internal_test_hosts
    if hostname not in allowed_domains:
        raise HTTPException(
            status_code=403,
            detail=f"Domínio '{hostname}' não autorizado na allowlist de saída.",
        )

    # Fixa a conexão no IP validado (anti-DNS rebinding), preservando Host e SNI original para TLS
    request_url = validated
    request_headers = dict(payload.headers)
    extensions: Dict[str, Any] = {}
    if pinned_ip and hostname not in allow_internal_test_hosts:
        try:
            ip_obj = ipaddress.ip_address(pinned_ip)
            host_ip = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip
        except ValueError:
            host_ip = pinned_ip
        port_part = f":{parsed.port}" if parsed.port else ""
        netloc_pinned = f"{host_ip}{port_part}"
        request_url = urlunparse(parsed._replace(netloc=netloc_pinned))
        request_headers.setdefault("Host", f"{hostname}{port_part}")
        if parsed.scheme == "https":
            extensions["sni_hostname"] = hostname

    max_bytes = max(1024, int(os.environ.get("EGRESS_MAX_RESPONSE_BYTES", str(MAX_GATEWAY_RESPONSE_BYTES))))
    async with httpx.AsyncClient(verify=True, follow_redirects=False) as client:
        async with client.stream(payload.method, request_url, headers=request_headers, json=payload.json_body, timeout=payload.timeout_seconds, extensions=extensions) as resp:
            content_len_raw = resp.headers.get("content-length")
            if content_len_raw and content_len_raw.isdigit() and int(content_len_raw) > max_bytes:
                raise HTTPException(
                    status_code=502,
                    detail="Resposta do provedor externo excede o limite máximo permitido pelo gateway.",
                )
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes(chunk_size=16384):
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(
                        status_code=502,
                        detail="Resposta streaming do provedor externo excedeu o limite máximo do gateway.",
                    )
                chunks.append(chunk)
            body_text = b"".join(chunks).decode("utf-8", errors="replace")
            resp_status = resp.status_code
            resp_headers = dict(resp.headers)
    return {
        "status_code": resp_status,
        "headers": resp_headers,
        "body": body_text,
        "pinned_ip": pinned_ip,
    }

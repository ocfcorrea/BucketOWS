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
    resolve_and_validate_external_url,
)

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

    allow_internal_test_hosts = {
        h.strip().lower()
        for h in os.environ.get("EGRESS_ALLOW_INTERNAL_TEST_HOSTS", "").split(",")
        if h.strip()
    }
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

    async with httpx.AsyncClient(verify=True, follow_redirects=False) as client:
        req = client.build_request(
            payload.method,
            request_url,
            headers=request_headers,
            json=payload.json_body,
            timeout=payload.timeout_seconds,
            extensions=extensions,
        )
        resp = await client.send(req)
    return {
        "status_code": resp.status_code,
        "headers": dict(resp.headers),
        "body": resp.text,
        "pinned_ip": pinned_ip,
    }

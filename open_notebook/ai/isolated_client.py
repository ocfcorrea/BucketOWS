"""Cliente isolado de provedores de IA (DEC-033): zero mutação de os.environ, zero fallback silencioso."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from uuid import uuid4

import httpx
from pydantic import BaseModel, Field

from open_notebook.processing.queue import GPUConcurrencyController
from open_notebook.security.audit import AuditLogger
from open_notebook.security.crypto import SecretCipher
from open_notebook.security.egress import (
    DataClassification,
    DLPResult,
    EgressPolicyGuard,
    EgressRequestContext,
)


class ProviderCredentialRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"pcred:{uuid4().hex}")
    name: str
    provider: str
    is_local: bool = False
    base_url: Optional[str] = None
    api_key_encrypted: Optional[str] = None
    enabled: bool = False
    models: List[str] = Field(default_factory=list)


@dataclass(frozen=True)
class IsolatedProviderConfig:
    """Configuração efêmera por requisição (nunca escrita em os.environ)."""

    provider: str
    model: str
    is_local: bool
    base_url: Optional[str]
    api_key: Optional[str]
    num_ctx: int = 4096


class IsolatedAIClientService:
    """Orquestra chamadas locais (Ollama) e externas autorizadas com isolamento estrito."""

    def __init__(
        self,
        *,
        cipher: SecretCipher,
        egress_guard: EgressPolicyGuard,
        audit: AuditLogger,
        gpu_controller: Optional[GPUConcurrencyController] = None,
    ) -> None:
        self.cipher = cipher
        self.egress_guard = egress_guard
        self.audit = audit
        self.gpu_controller = gpu_controller or GPUConcurrencyController(
            max_gpu_tasks=int(os.environ.get("GPU_CONCURRENCY", "1"))
        )
        self.credentials: Dict[str, ProviderCredentialRecord] = {}
        self.usage_logs: List[Dict[str, Any]] = []

    def register_credential(
        self,
        *,
        name: str,
        provider: str,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        is_local: bool = False,
        enabled: bool = False,
        models: Optional[List[str]] = None,
        actor_id: Optional[str] = None,
    ) -> ProviderCredentialRecord:
        enc_key = (
            self.cipher.encrypt(api_key, context=f"provider:{provider}")
            if api_key
            else None
        )
        rec = ProviderCredentialRecord(
            name=name,
            provider=provider.lower(),
            is_local=is_local or provider.lower() == "ollama",
            base_url=base_url,
            api_key_encrypted=enc_key,
            enabled=enabled,
            models=models or [],
        )
        self.credentials[rec.id] = rec
        self.audit.record(
            action="ai.credentials.create",
            resource_type="provider_credential",
            resource_id=rec.id,
            outcome="success",
            actor_id=actor_id,
            details={"provider": rec.provider, "is_local": rec.is_local},
        )
        return rec

    def resolve_isolated_config(
        self,
        *,
        credential_id: str,
        model: str,
        user_id: str,
        library_ids: List[str],
        classifications: List[DataClassification],
        resource_external_allowed: bool,
        user_approved_transfer: bool,
        payload_text: str,
        num_ctx: int = 4096,
    ) -> tuple[IsolatedProviderConfig, DLPResult]:
        """Resolve configuração isolada por chamada após validar EgressPolicyGuard e DLP."""
        cred = self.credentials.get(credential_id)
        if not cred or not cred.enabled:
            raise PermissionError("Provedor ou credencial inexistente ou desabilitada.")

        dlp_res = self.egress_guard.evaluate(
            EgressRequestContext(
                user_id=user_id,
                provider=cred.provider,
                model=model,
                is_local_provider=cred.is_local,
                library_ids=library_ids,
                classifications=classifications,
                resource_external_allowed=resource_external_allowed,
                user_approved_transfer=user_approved_transfer,
                payload_text=payload_text,
            )
        )

        # Descriptografia apenas em memória local da chamada (nunca em os.environ!)
        plain_key = (
            self.cipher.decrypt(cred.api_key_encrypted, context=f"provider:{cred.provider}")
            if cred.api_key_encrypted
            else None
        )
        cfg = IsolatedProviderConfig(
            provider=cred.provider,
            model=model,
            is_local=cred.is_local,
            base_url=cred.base_url,
            api_key=plain_key,
            num_ctx=num_ctx,
        )
        if not cred.is_local:
            self.audit.record(
                action="ai.external_transfer",
                resource_type="ai_provider",
                resource_id=cred.id,
                outcome="success",
                actor_id=user_id,
                details={
                    "provider": cred.provider,
                    "model": model,
                    "libraries": library_ids,
                    "dlp_findings": len(dlp_res.findings),
                },
            )
        return cfg, dlp_res

    async def call_ollama_chat(
        self,
        *,
        base_url: str,
        model: str,
        prompt: str,
        num_ctx: int = 4096,
        timeout_seconds: float = 180.0,
    ) -> str:
        """Executa inferência local no Ollama sob controle de concorrência da GPU (nunca faz fallback externo)."""
        async def _invoke() -> str:
            url = f"{base_url.rstrip('/')}/api/generate"
            async with httpx.AsyncClient(timeout=timeout_seconds) as client:
                resp = await client.post(
                    url,
                    json={
                        "model": model,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"num_ctx": num_ctx},
                    },
                )
                resp.raise_for_status()
                return str(resp.json().get("response", ""))

        return await self.gpu_controller.run_exclusive(f"ollama:{model}", _invoke)

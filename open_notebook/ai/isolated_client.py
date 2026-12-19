"""Cliente isolado de provedores de IA (DEC-033): zero mutação de os.environ, zero fallback silencioso."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Dict, List, MutableMapping, Optional
from uuid import uuid4

import httpx
from pydantic import BaseModel, Field

from open_notebook.database.state_store import (
    PersistentModelMap,
    SurrealBackend,
    to_record_id,
)
from open_notebook.processing.queue import GPUConcurrencyController
from open_notebook.security.audit import AuditLogger
from open_notebook.security.crypto import SecretCipher
from open_notebook.security.egress import (
    DataClassification,
    DLPResult,
    EgressPolicyGuard,
    EgressPolicyViolation,
    EgressRequestContext,
    get_allowed_internal_test_hosts,
    resolve_and_validate_external_url,
    validate_ollama_url,
)

OPENAI_COMPAT_DEFAULT_URLS: Dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "opencode": "https://opencode.ai/zen/v1",
    "opencode_zen": "https://opencode.ai/zen/v1",
    "mistral": "https://api.mistral.ai/v1",
    "groq": "https://api.groq.com/openai/v1",
    "xai": "https://api.x.ai/v1",
    "together": "https://api.together.xyz/v1",
    "fireworks": "https://api.fireworks.ai/inference/v1",
}


class ProviderCredentialRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"ai_provider_credential:{uuid4().hex}")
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
        backend: Optional[SurrealBackend] = None,
    ) -> None:
        self.cipher = cipher
        self.egress_guard = egress_guard
        self.audit = audit
        self.backend = backend
        self.gpu_controller = gpu_controller or GPUConcurrencyController(
            max_gpu_tasks=int(os.environ.get("GPU_CONCURRENCY", "1")),
            backend=backend,
        )
        self.credentials: MutableMapping[str, ProviderCredentialRecord] = PersistentModelMap(
            table="ai_provider_credential",
            model_cls=ProviderCredentialRecord,
            backend=backend,
        )
        self.usage_logs: List[Dict[str, Any]] = []

    def _record_usage(
        self,
        *,
        user_id: str,
        provider: str,
        model: str,
        is_local: bool,
        status: str,
        tokens_in: int = 0,
        tokens_out: int = 0,
        latency_ms: int = 0,
    ) -> None:
        entry = {
            "user_id": user_id,
            "provider": provider,
            "model": model,
            "is_local": is_local,
            "status": status,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "latency_ms": latency_ms,
            "created_at": datetime.now(timezone.utc),
        }
        self.usage_logs.append(entry)
        if self.backend is not None:
            try:
                rid = to_record_id("ai_usage_log", uuid4().hex)
                self.backend.query("CREATE $rid CONTENT $data;", {"rid": rid, "data": entry})
            except Exception:
                pass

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
        provider_norm = provider.strip().lower()
        if provider_norm in ("local_whisper", "local_embeddings"):
            raise ValueError(
                f"Provedor '{provider_norm}' é exclusivo para pipelines locais de mídia/embeddings e não pode ser cadastrado como provedor de chat."
            )
        # Localidade determinada exclusivamente pelo servidor (RG05-004): nunca confiar em is_local arbitrário
        derived_is_local = provider_norm == "ollama"
        validated_base_url: Optional[str] = None
        if base_url and base_url.strip():
            if provider_norm == "ollama":
                validated_base_url = validate_ollama_url(base_url)
            else:
                validated_base_url, _ = resolve_and_validate_external_url(
                    base_url,
                    allow_internal_hosts=get_allowed_internal_test_hosts() or None,
                    resolve_dns=False,
                )

        enc_key = (
            self.cipher.encrypt(api_key, context=f"provider:{provider_norm}")
            if api_key
            else None
        )
        rec = ProviderCredentialRecord(
            name=name,
            provider=provider_norm,
            is_local=derived_is_local,
            base_url=validated_base_url,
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

        provider_norm = cred.provider.strip().lower()
        if provider_norm in ("local_whisper", "local_embeddings"):
            raise ValueError(
                f"Provedor '{provider_norm}' não suporta execução de chat."
            )
        derived_is_local = provider_norm == "ollama"
        if cred.base_url:
            if provider_norm == "ollama":
                validate_ollama_url(cred.base_url)
            else:
                resolve_and_validate_external_url(
                    cred.base_url,
                    allow_internal_hosts=get_allowed_internal_test_hosts() or None,
                    resolve_dns=False,
                )

        dlp_res = self.egress_guard.evaluate(
            EgressRequestContext(
                user_id=user_id,
                provider=provider_norm,
                model=model,
                is_local_provider=derived_is_local,
                library_ids=library_ids,
                classifications=classifications,
                resource_external_allowed=resource_external_allowed,
                user_approved_transfer=user_approved_transfer,
                payload_text=payload_text,
            )
        )

        # Descriptografia preservando o contexto armazenado originalmente (compatível com registros legados sem trim)
        plain_key = (
            self.cipher.decrypt(cred.api_key_encrypted, context=f"provider:{cred.provider}")
            if cred.api_key_encrypted
            else None
        )
        cfg = IsolatedProviderConfig(
            provider=provider_norm,
            model=model,
            is_local=derived_is_local,
            base_url=cred.base_url,
            api_key=plain_key,
            num_ctx=num_ctx,
        )
        if not derived_is_local:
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

    @staticmethod
    def build_external_adapter_request(
        cfg: IsolatedProviderConfig,
        *,
        prompt: str,
        system_instruction: Optional[str] = None,
    ) -> tuple[str, Dict[str, str], Dict[str, Any]]:
        """Constrói requisição isolada específica do provedor sem mutar ambiente global."""
        if not cfg.api_key:
            raise PermissionError(
                f"Credencial para provedor '{cfg.provider}' não possui chave configurada."
            )
        p = cfg.provider.strip().lower()
        sys_text = (
            system_instruction
            or "Responda sempre em português brasileiro claro e baseie-se estritamente nas fontes."
        )

        if p == "anthropic":
            base = (cfg.base_url or "https://api.anthropic.com/v1").rstrip("/")
            target_url = f"{base}/messages"
            headers = {
                "x-api-key": cfg.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            }
            body: Dict[str, Any] = {
                "model": cfg.model,
                "max_tokens": 2048,
                "system": sys_text,
                "messages": [{"role": "user", "content": prompt}],
            }
            return target_url, headers, body

        if p in ("gemini", "google", "google_gemini"):
            base = (cfg.base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
            target_url = f"{base}/models/{cfg.model}:generateContent"
            headers = {
                "x-goog-api-key": cfg.api_key,
                "content-type": "application/json",
            }
            body = {
                "systemInstruction": {"parts": [{"text": sys_text}]},
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            }
            return target_url, headers, body

        if p == "azure_openai":
            if not cfg.base_url:
                raise ValueError("Azure OpenAI exige base_url configurada explicitamente.")
            base = cfg.base_url.rstrip("/")
            target_url = (
                base
                if "/chat/completions" in base
                else f"{base}/chat/completions?api-version=2024-10-21"
            )
            headers = {
                "api-key": cfg.api_key,
                "content-type": "application/json",
            }
            body = {
                "model": cfg.model,
                "messages": [
                    {"role": "system", "content": sys_text},
                    {"role": "user", "content": prompt},
                ],
            }
            return target_url, headers, body

        base = (cfg.base_url or OPENAI_COMPAT_DEFAULT_URLS.get(p, "")).rstrip("/")
        if not base:
            raise ValueError(f"Provedor externo '{cfg.provider}' não suportado.")
        target_url = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
        headers = {
            "authorization": f"Bearer {cfg.api_key}",
            "content-type": "application/json",
        }
        body = {
            "model": cfg.model,
            "messages": [
                {"role": "system", "content": sys_text},
                {"role": "user", "content": prompt},
            ],
        }
        return target_url, headers, body

    @staticmethod
    def parse_external_adapter_response(provider: str, raw_body: str) -> tuple[str, int, int]:
        """Extrai resposta textual e contagem aproximada de tokens por adaptador."""
        data = json.loads(raw_body)
        p = provider.strip().lower()
        if p == "anthropic":
            blocks = data.get("content") or []
            text = "\n".join(str(b.get("text", "")) for b in blocks if b.get("type") == "text")
            usage = data.get("usage") or {}
            return text.strip(), int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))
        if p in ("gemini", "google", "google_gemini"):
            cands = data.get("candidates") or []
            text = ""
            if cands:
                parts = ((cands[0].get("content") or {}).get("parts")) or []
                text = "\n".join(str(part.get("text", "")) for part in parts if "text" in part)
            usage = data.get("usageMetadata") or {}
            return (
                text.strip(),
                int(usage.get("promptTokenCount", 0)),
                int(usage.get("candidatesTokenCount", 0)),
            )
        choices = data.get("choices") or []
        text = ""
        if choices:
            msg = choices[0].get("message") or {}
            text = str(msg.get("content", "")).strip()
        usage = data.get("usage") or {}
        return text, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))

    async def call_ollama_chat(
        self,
        *,
        base_url: str,
        model: str,
        prompt: str,
        user_id: str = "system",
        num_ctx: int = 4096,
        timeout_seconds: float = 180.0,
    ) -> str:
        """Executa inferência local no Ollama sob controle de concorrência da GPU (nunca faz fallback externo)."""
        safe_ollama_base = validate_ollama_url(base_url)
        t0 = time.monotonic()

        async def _invoke() -> str:
            url = f"{safe_ollama_base}/api/generate"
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
                payload = resp.json()
                answer = str(payload.get("response", ""))
                self._record_usage(
                    user_id=user_id,
                    provider="ollama",
                    model=model,
                    is_local=True,
                    status="success",
                    tokens_in=int(payload.get("prompt_eval_count", 0)),
                    tokens_out=int(payload.get("eval_count", 0)),
                    latency_ms=int((time.monotonic() - t0) * 1000),
                )
                return answer

        try:
            return await self.gpu_controller.run_exclusive(f"ollama:{model}", _invoke)
        except Exception:
            self._record_usage(
                user_id=user_id,
                provider="ollama",
                model=model,
                is_local=True,
                status="error",
                latency_ms=int((time.monotonic() - t0) * 1000),
            )
            raise

    async def stream_ollama_chat(
        self,
        *,
        base_url: str,
        model: str,
        prompt: str,
        user_id: str = "system",
        num_ctx: int = 4096,
        timeout_seconds: float = 180.0,
    ) -> AsyncGenerator[str, None]:
        """Executa streaming SSE real token-a-token no Ollama sem bufferizar a resposta completa."""
        safe_ollama_base = validate_ollama_url(base_url)
        t0 = time.monotonic()
        url = f"{safe_ollama_base}/api/generate"
        prompt_eval_count = 0
        eval_count = 0
        saw_done = False

        async with self.gpu_controller.hold_exclusive(f"ollama-stream:{model}") as lease_lost:
            try:
                async with httpx.AsyncClient(timeout=timeout_seconds) as client:
                    async with client.stream(
                        "POST",
                        url,
                        json={
                            "model": model,
                            "prompt": prompt,
                            "stream": True,
                            "options": {"num_ctx": num_ctx},
                        },
                    ) as resp:
                        resp.raise_for_status()
                        async for line in resp.aiter_lines():
                            if lease_lost.is_set():
                                raise RuntimeError("Lease de GPU perdido durante streaming.")
                            if not line:
                                continue
                            try:
                                chunk = json.loads(line)
                            except ValueError:
                                continue
                            if chunk.get("error"):
                                raise RuntimeError(f"Erro no stream Ollama: {chunk['error']}")
                            delta = str(chunk.get("response", ""))
                            if delta:
                                yield delta
                            if chunk.get("done") is True:
                                saw_done = True
                                prompt_eval_count = int(chunk.get("prompt_eval_count", 0))
                                eval_count = int(chunk.get("eval_count", 0))
                        if not saw_done:
                            raise RuntimeError(
                                "Stream Ollama encerrado sem confirmação terminal ('done: true')."
                            )
                self._record_usage(
                    user_id=user_id,
                    provider="ollama",
                    model=model,
                    is_local=True,
                    status="success",
                    tokens_in=prompt_eval_count,
                    tokens_out=eval_count,
                    latency_ms=int((time.monotonic() - t0) * 1000),
                )
            except Exception:
                self._record_usage(
                    user_id=user_id,
                    provider="ollama",
                    model=model,
                    is_local=True,
                    status="error",
                    latency_ms=int((time.monotonic() - t0) * 1000),
                )
                raise

    async def execute_external_chat(
        self,
        cfg: IsolatedProviderConfig,
        *,
        prompt: str,
        user_id: str,
        system_instruction: Optional[str] = None,
        timeout_seconds: float = 90.0,
    ) -> str:
        """Executa chamada externa exclusivamente através do gateway `bucketows-egress`."""
        # Revalidação de admissão no ponto de envio (a política pode ter mudado entre a
        # resolução do contexto e a chamada de rede; kill switch/revogações valem já).
        self.egress_guard.assert_external_call_allowed(
            user_id=user_id, provider=cfg.provider, model=cfg.model
        )
        gateway_url = (
            os.environ.get("EGRESS_GATEWAY_URL")
            or os.environ.get("EGRESS_PROXY_URL")
            or "http://bucketows-egress:8080"
        ).rstrip("/")
        egress_token = (os.environ.get("EGRESS_SHARED_TOKEN") or "").strip()
        if not egress_token:
            raise EgressPolicyViolation(
                "Gateway bucketows-egress sem EGRESS_SHARED_TOKEN independente configurado."
            )

        target_url, headers, body = self.build_external_adapter_request(
            cfg,
            prompt=prompt,
            system_instruction=system_instruction,
        )
        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            gw_resp = await client.post(
                f"{gateway_url}/forward",
                headers={"X-Egress-Token": egress_token},
                json={
                    "method": "POST",
                    "target_url": target_url,
                    "headers": headers,
                    "json_body": body,
                    "timeout_seconds": timeout_seconds,
                },
            )
        if gw_resp.status_code >= 400:
            detail = gw_resp.text[:300]
            self._record_usage(
                user_id=user_id,
                provider=cfg.provider,
                model=cfg.model,
                is_local=False,
                status="blocked",
                latency_ms=int((time.monotonic() - t0) * 1000),
            )
            raise EgressPolicyViolation(
                f"Gateway bloqueou ou recusou chamada externa ({gw_resp.status_code}): {detail}"
            )

        gw_data = gw_resp.json()
        upstream_status = int(gw_data.get("status_code", 502))
        upstream_body = str(gw_data.get("body", ""))
        if upstream_status >= 400:
            self._record_usage(
                user_id=user_id,
                provider=cfg.provider,
                model=cfg.model,
                is_local=False,
                status="error",
                latency_ms=int((time.monotonic() - t0) * 1000),
            )
            raise RuntimeError(
                f"Provedor externo '{cfg.provider}' retornou HTTP {upstream_status}."
            )

        answer, tok_in, tok_out = self.parse_external_adapter_response(cfg.provider, upstream_body)
        self._record_usage(
            user_id=user_id,
            provider=cfg.provider,
            model=cfg.model,
            is_local=False,
            status="success",
            tokens_in=tok_in,
            tokens_out=tok_out,
            latency_ms=int((time.monotonic() - t0) * 1000),
        )
        return answer

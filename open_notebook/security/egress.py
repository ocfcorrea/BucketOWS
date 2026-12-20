"""Políticas determinísticas de saída (EgressPolicyGuard), DLP e proteção SSRF."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import threading
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Iterable, List, Literal, Optional, Set, Tuple
from urllib.parse import urlparse

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from open_notebook.database.state_store import SurrealBackend


class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"

    @property
    def rank(self) -> int:
        return {
            DataClassification.PUBLIC: 0,
            DataClassification.INTERNAL: 1,
            DataClassification.CONFIDENTIAL: 2,
            DataClassification.RESTRICTED: 3,
        }[self]

    @classmethod
    def most_restrictive(
        cls, classifications: Iterable["DataClassification"]
    ) -> "DataClassification":
        highest = cls.PUBLIC
        for item in classifications:
            if item.rank > highest.rank:
                highest = item
        return highest


class EgressPolicyViolation(PermissionError):
    """Violação determinística de política de comunicação externa."""


class SSRFViolationError(ValueError):
    """Endereço ou esquema bloqueado pela proteção contra SSRF."""


class DLPFinding(BaseModel):
    category: str
    match_preview: str
    severity: Literal["medium", "high", "critical"]


class DLPResult(BaseModel):
    blocked: bool = False
    requires_approval: bool = False
    findings: List[DLPFinding] = Field(default_factory=list)
    redacted_text: str


class DLPScanner:
    """Scanner determinístico local pré-egress (nunca usa IA externa para decidir saída)."""

    _PATTERNS: List[Tuple[str, re.Pattern[str], Literal["medium", "high", "critical"]]] = [
        ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "critical"),
        ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "critical"),
        ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "critical"),
        ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "critical"),
        ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"),
        ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}\b", re.I), "high"),
        ("cpf_br", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "medium"),
        ("cnpj_br", re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"), "medium"),
    ]

    def scan(
        self,
        text: str,
        mode: Literal["block", "alert", "require_approval", "mask"] = "block",
    ) -> DLPResult:
        findings: List[DLPFinding] = []
        redacted = text
        for category, pattern, severity in self._PATTERNS:
            for m in pattern.finditer(text):
                raw = m.group(0)
                preview = raw[:4] + "..." + raw[-2:] if len(raw) > 8 else "***"
                findings.append(
                    DLPFinding(category=category, match_preview=preview, severity=severity)
                )
            if mode == "mask":
                redacted = pattern.sub(f"[MASCARADO:{category}]", redacted)

        if not findings:
            return DLPResult(blocked=False, requires_approval=False, findings=[], redacted_text=text)

        has_high_or_crit = any(f.severity in ("high", "critical") for f in findings)
        return DLPResult(
            blocked=(mode == "block" and has_high_or_crit),
            requires_approval=(mode == "require_approval"),
            findings=findings,
            redacted_text=redacted if mode == "mask" else text,
        )


class EgressPolicyConfig(BaseModel):
    """Configuração administrativa de comunicação externa (Administração → Comunicação externa)."""

    allow_external_ai: bool = False
    authorized_providers: Set[str] = Field(default_factory=set)
    authorized_models: Set[str] = Field(default_factory=set)
    authorized_user_ids: Set[str] = Field(default_factory=set)
    authorized_library_ids: Set[str] = Field(default_factory=set)
    allowed_classifications: Set[DataClassification] = Field(
        default_factory=lambda: {DataClassification.PUBLIC, DataClassification.INTERNAL}
    )
    require_explicit_approval: bool = True
    dlp_mode: Literal["block", "alert", "require_approval", "mask"] = "block"
    emergency_kill_switch: bool = False
    # Versão persistente incrementada atomicamente a cada gravação administrativa.
    config_version: int = 1


class EgressRequestContext(BaseModel):
    user_id: str
    provider: str
    model: str
    is_local_provider: bool
    library_ids: List[str] = Field(default_factory=list)
    classifications: List[DataClassification] = Field(
        default_factory=lambda: [DataClassification.INTERNAL]
    )
    resource_external_allowed: bool = False
    user_approved_transfer: bool = False
    payload_text: str = ""


class EgressPolicyGuard:
    """Portão determinístico obrigatório antes de qualquer chamada externa (Seções 44–45)."""

    LOCAL_PROVIDERS = frozenset({"ollama", "local_whisper"})

    def __init__(
        self,
        config: Optional[EgressPolicyConfig] = None,
        *,
        backend: Optional["SurrealBackend"] = None,
    ) -> None:
        self.backend = backend
        self._config_lock = threading.RLock()
        self._save_lock = threading.Lock()
        if config is not None:
            self.config = config.model_copy(deep=True)
        else:
            self.config = EgressPolicyConfig(
                allow_external_ai=(
                    os.environ.get("ALLOW_EXTERNAL_AI", "false").strip().lower() == "true"
                )
            )
            if backend is not None:
                self.load_from_backend()
        self.dlp = DLPScanner()

    def _local_config_snapshot(self) -> EgressPolicyConfig:
        with self._config_lock:
            return self.config.model_copy(deep=True)

    def load_from_backend(self) -> EgressPolicyConfig:
        if self.backend is None:
            return self._local_config_snapshot()
        loaded = self.resolve_effective_config(allow_unconfigured=True)
        with self._config_lock:
            if int(loaded.config_version or 1) >= int(self.config.config_version or 1):
                self.config = loaded.model_copy(deep=True)
        return loaded

    def resolve_effective_config(
        self, *, allow_unconfigured: bool = False
    ) -> EgressPolicyConfig:
        """Relê a política persistida antes de cada admissão de novo efeito externo.

        - Sem backend (runtime em memória): usa a configuração local.
        - Backend presente com linha persistida: a linha do banco é autoridade
          (outro processo pode ter ativado o kill switch ou revogado autorização).
        - Backend presente sem linha persistida: ``allow_unconfigured=True`` é permitido
          apenas para leitura/edição administrativa inicial; na admissão de chamadas
          externas (padrão) o estado não configurado é fail-closed.
        - Falha de leitura ou linha corrompida: fail-closed (EgressPolicyViolation).
        """
        if self.backend is None:
            return self._local_config_snapshot()
        try:
            row = self.backend.get_by_id("egress_policy:singleton")
        except Exception as exc:
            raise EgressPolicyViolation(
                "Política de comunicação externa indisponível no banco; envio bloqueado (fail-closed)."
            ) from exc
        if not row:
            if allow_unconfigured:
                return self._local_config_snapshot()
            raise EgressPolicyViolation(
                "Política de comunicação externa não configurada no banco; envio bloqueado (fail-closed)."
            )
        raw = dict(row)
        # Linhas anteriores à migration 39 não possuem config_version persistida.
        if raw.get("config_version") is None:
            raw.pop("config_version", None)
        try:
            persisted = EgressPolicyConfig.model_validate(raw)
        except Exception as exc:
            raise EgressPolicyViolation(
                "Política persistida de comunicação externa inválida; envio bloqueado (fail-closed)."
            ) from exc
        # Atualiza somente a cópia local de leitura se for mais nova; a persistência e a
        # resposta administrativa usam sempre o snapshot explícito transmitido/confirmado.
        with self._config_lock:
            if int(persisted.config_version or 1) >= int(self.config.config_version or 1):
                self.config = persisted.model_copy(deep=True)
        return persisted

    def assert_external_call_allowed(
        self, *, user_id: str, provider: str, model: str
    ) -> EgressPolicyConfig:
        """Revalida a política persistida imediatamente antes de uma chamada externa.

        Fecha a janela entre a resolução do contexto e o envio: kill switch, desligamento
        global, provedor/modelo/usuário revogados por outro processo bloqueiam a chamada.
        """
        provider_norm = provider.strip().lower()
        config = self.resolve_effective_config()
        if provider_norm in self.LOCAL_PROVIDERS:
            return config
        if config.emergency_kill_switch:
            raise EgressPolicyViolation(
                "Comunicação externa bloqueada pelo modo de emergência administrativo."
            )
        if not config.allow_external_ai:
            raise EgressPolicyViolation(
                "Envio para provedores externos está desabilitado na política global."
            )
        if provider_norm not in {p.lower() for p in config.authorized_providers}:
            raise EgressPolicyViolation(
                f"Provedor externo '{provider}' não está autorizado."
            )
        if model not in config.authorized_models:
            raise EgressPolicyViolation(
                f"Modelo '{model}' não está autorizado para envio externo."
            )
        if user_id not in config.authorized_user_ids:
            raise EgressPolicyViolation(
                "Usuário não possui autorização para comunicação externa de IA."
            )
        return config

    def save_to_backend(
        self, config: Optional[EgressPolicyConfig] = None
    ) -> EgressPolicyConfig:
        """Persiste explicitamente a política recebida e retorna o snapshot confirmado.

        Nunca relê ``self.config`` durante a persistência: chamadas concorrentes de leitura
        ou de outro PUT não podem substituir o candidato entre a composição e a gravação.
        A versão atribuída atomicamente na transação é aplicada ao snapshot retornado e
        somente então atualiza a cópia local. Gravações são serializadas por ``_save_lock``;
        leituras concorrentes não ficam bloqueadas durante a transação e só atualizam o
        cache local monotonicamente pela versão persistida.
        """
        with self._save_lock:
            if config is not None:
                candidate = config.model_copy(deep=True)
            else:
                with self._config_lock:
                    candidate = self.config.model_copy(deep=True)
            if self.backend is None:
                with self._config_lock:
                    current_version = int(getattr(self.config, "config_version", 1) or 1)
                    saved = candidate.model_copy(
                        deep=True, update={"config_version": current_version + 1}
                    )
                    self.config = saved.model_copy(deep=True)
                return saved
            payload = candidate.model_dump(mode="python")
            payload["allowed_classifications"] = [
                c.value if isinstance(c, DataClassification) else str(c)
                for c in candidate.allowed_classifications
            ]
            payload["updated_at"] = datetime.now(timezone.utc)
            for set_field in (
                "authorized_providers",
                "authorized_models",
                "authorized_user_ids",
                "authorized_library_ids",
            ):
                payload[set_field] = sorted(str(x) for x in payload.get(set_field, []))
            # Versão persistente atribuída atomicamente na transação (nunca confia em valor do cliente).
            tx_sql = """
BEGIN TRANSACTION;
LET $cur = (SELECT VALUE config_version FROM egress_policy:singleton LIMIT 1);
LET $next = (($cur[0] ?? 0) + 1);
UPSERT egress_policy:singleton CONTENT $data;
UPDATE egress_policy:singleton SET config_version = $next;
COMMIT TRANSACTION;
RETURN {config_version: $next};
"""
            try:
                result = self.backend.run_transaction(tx_sql, {"data": payload})
            except EgressPolicyViolation:
                raise
            except Exception as exc:
                raise EgressPolicyViolation(
                    "Falha ao persistir a política de comunicação externa; alteração não confirmada (fail-closed)."
                ) from exc
            assigned = None
            if result and isinstance(result[0], dict):
                assigned = result[0].get("config_version")
            if isinstance(assigned, bool) or not isinstance(assigned, int) or assigned < 1:
                raise EgressPolicyViolation(
                    "Resposta inválida ao persistir a política de comunicação externa (fail-closed)."
                )
            saved = candidate.model_copy(deep=True, update={"config_version": assigned})
            with self._config_lock:
                # Um leitor concorrente pode ter carregado versão mais nova após o commit;
                # nunca sobrescreve cache local com snapshot obsoleto.
                if int(assigned) >= int(self.config.config_version or 1):
                    self.config = saved.model_copy(deep=True)
            return saved

    def evaluate(self, ctx: EgressRequestContext) -> DLPResult:
        provider_norm = ctx.provider.strip().lower()

        # Localidade nunca é confiada de entrada arbitrária do cliente (RG05-004)
        is_local = provider_norm in self.LOCAL_PROVIDERS
        if is_local:
            return DLPResult(redacted_text=ctx.payload_text)

        # Revalida a política persistida no ponto de admissão de cada novo efeito externo
        # (kill switch e revogações feitas por outro processo valem imediatamente).
        config = self.resolve_effective_config()

        if config.emergency_kill_switch:
            raise EgressPolicyViolation(
                "Comunicação externa bloqueada pelo modo de emergência administrativo."
            )

        if not config.allow_external_ai:
            raise EgressPolicyViolation(
                "Envio para provedores externos está desabilitado na política global."
            )

        # 1. Provedor autorizado
        if provider_norm not in {p.lower() for p in config.authorized_providers}:
            raise EgressPolicyViolation(
                f"Provedor externo '{ctx.provider}' não está autorizado."
            )

        # 2. Modelo autorizado
        if ctx.model not in config.authorized_models:
            raise EgressPolicyViolation(
                f"Modelo '{ctx.model}' não está autorizado para envio externo."
            )

        # 3. Usuário autorizado
        if ctx.user_id not in config.authorized_user_ids:
            raise EgressPolicyViolation(
                "Usuário não possui autorização para comunicação externa de IA."
            )

        # 4. Recurso autorizado
        if not ctx.resource_external_allowed:
            raise EgressPolicyViolation(
                "A política de privacidade dos recursos selecionados proíbe envio externo."
            )

        if ctx.library_ids and config.authorized_library_ids:
            unauthorized_libs = [
                lib for lib in ctx.library_ids if lib not in config.authorized_library_ids
            ]
            if unauthorized_libs:
                raise EgressPolicyViolation(
                    "Biblioteca selecionada não está autorizada para consulta externa."
                )

        # 5. Classificação compatível (sempre vence a mais restritiva)
        effective_class = DataClassification.most_restrictive(ctx.classifications)
        if effective_class == DataClassification.RESTRICTED:
            raise EgressPolicyViolation(
                "Conteúdo com classificação RESTRITA nunca pode ser enviado a provedores externos."
            )
        if effective_class not in config.allowed_classifications:
            raise EgressPolicyViolation(
                f"Classificação '{effective_class.value}' não autorizada para envio externo."
            )

        # 6. Política de confirmação
        if config.require_explicit_approval and not ctx.user_approved_transfer:
            raise EgressPolicyViolation(
                f"Confirmação explícita exigida antes de enviar trechos ao provedor '{ctx.provider}'."
            )

        dlp_result = self.dlp.scan(ctx.payload_text, mode=config.dlp_mode)
        if dlp_result.blocked:
            cats = ", ".join(sorted({f.category for f in dlp_result.findings}))
            raise EgressPolicyViolation(
                f"Envio bloqueado pelo DLP por conter dados sensíveis ({cats})."
            )
        if dlp_result.requires_approval and not ctx.user_approved_transfer:
            raise EgressPolicyViolation(
                "Envio requer aprovação explícita após detecção do DLP."
            )

        return dlp_result


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if hasattr(ip, "ipv4_mapped") and ip.ipv4_mapped:
        return _is_forbidden_ip(ip.ipv4_mapped)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or str(ip) == "fd00:ec2::254"
    )


def resolve_and_validate_external_url(
    url: str,
    *,
    allow_internal_hosts: Optional[Set[str]] = None,
    resolve_dns: bool = True,
) -> Tuple[str, Optional[str]]:
    """Valida URL contra SSRF e retorna (url_validada, ip_seguro_fixado) contra DNS rebinding."""
    if not url or not url.strip():
        raise SSRFViolationError("URL não pode ser vazia.")

    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SSRFViolationError(
            f"Esquema '{parsed.scheme}' não permitido; use apenas http ou https."
        )
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFViolationError("Hostname inválido na URL.")

    allowed_hosts = {h.lower() for h in (allow_internal_hosts or set())}
    if hostname in allowed_hosts:
        return url.strip(), None

    if hostname in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or hostname.endswith(
        (".local", ".internal", ".localhost")
    ):
        raise SSRFViolationError(
            f"Destino interno '{hostname}' bloqueado pela proteção contra SSRF."
        )

    try:
        ip = ipaddress.ip_address(hostname)
        if _is_forbidden_ip(ip):
            raise SSRFViolationError(
                f"Endereço IP restrito '{hostname}' bloqueado contra SSRF."
            )
        return url.strip(), str(ip)
    except ValueError as exc:
        if isinstance(exc, SSRFViolationError):
            raise

    # Captura representações numéricas alternativas (decimal, octal, hex) aceitas por socket.inet_aton
    try:
        packed = socket.inet_aton(hostname)
        alt_ip = ipaddress.ip_address(socket.inet_ntoa(packed))
        if _is_forbidden_ip(alt_ip):
            raise SSRFViolationError(
                f"Endereço IP alternativo restrito '{hostname}' ({alt_ip}) bloqueado contra SSRF."
            )
        return url.strip(), str(alt_ip)
    except OSError:
        pass

    pinned_ip: Optional[str] = None
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        except socket.gaierror as exc:
            raise SSRFViolationError(
                f"Não foi possível resolver o host '{hostname}'."
            ) from exc
        for _fam, _type, _proto, _canon, sockaddr in infos:
            ip_str = str(sockaddr[0])
            try:
                resolved_ip = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if _is_forbidden_ip(resolved_ip):
                raise SSRFViolationError(
                    f"Host '{hostname}' resolve para IP restrito '{ip_str}'."
                )
            if pinned_ip is None:
                pinned_ip = str(resolved_ip)

    return url.strip(), pinned_ip


def validate_external_url(
    url: str,
    *,
    allow_internal_hosts: Optional[Set[str]] = None,
    resolve_dns: bool = True,
) -> str:
    """Valida URL contra SSRF; bloqueia loopback, rede interna e metadados para usuários."""
    validated, _ = resolve_and_validate_external_url(
        url,
        allow_internal_hosts=allow_internal_hosts,
        resolve_dns=resolve_dns,
    )
    return validated


def get_allowed_internal_test_hosts() -> Set[str]:
    """Permite hosts internos de teste APENAS fora de produção (APP_ENV in test/testing)."""
    app_env = os.environ.get("APP_ENV", "production").strip().lower()
    if app_env not in ("test", "testing"):
        return set()
    return {
        h.strip().lower()
        for h in os.environ.get("EGRESS_ALLOW_INTERNAL_TEST_HOSTS", "").split(",")
        if h.strip()
    }


def validate_ollama_url(url: str) -> str:
    """Restringe endpoints Ollama exclusivamente à origem autorizada configurada pelo servidor."""
    raw = (url or "").strip()
    if not raw:
        raise SSRFViolationError("URL do Ollama não pode ser vazia.")
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SSRFViolationError("Esquema ou destino inválido para Ollama.")
    candidate_origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"

    configured = [
        os.environ.get("OLLAMA_URL", ""),
        os.environ.get("OLLAMA_BASE_URL", ""),
        os.environ.get("OLLAMA_API_BASE", ""),
        "http://bucketows-ollama:11434",
    ]
    allowed_origins: Set[str] = set()
    for val in configured:
        cleaned = (val or "").strip()
        if not cleaned:
            continue
        cp = urlparse(cleaned)
        if cp.scheme in ("http", "https") and cp.netloc:
            allowed_origins.add(f"{cp.scheme.lower()}://{cp.netloc.lower()}")

    if candidate_origin not in allowed_origins:
        raise SSRFViolationError(
            f"Endpoint Ollama '{candidate_origin}' não autorizado pela configuração do servidor."
        )
    return raw.rstrip("/")

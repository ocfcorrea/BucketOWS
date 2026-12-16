"""Motor genérico de preflight e relatório objetivo de prontidão (PASS/WARN/FAIL/NOT VERIFIED/UNSUPPORTED)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

VALID_VALIDATION_SCOPES = ("configuration", "local-host", "remote-host")

VERDICT_NOT_READY = "NOT READY"
VERDICT_MANUAL_ACTION = "MANUAL ACTION REQUIRED"
VERDICT_HOST_VALIDATION = "HOST VALIDATION REQUIRED"
VERDICT_CONFIGURATION_VALIDATED = "CONFIGURATION VALIDATED"
VERDICT_READY = "READY FOR CONTROLLED DEPLOYMENT"

EXIT_CODE_READY_OR_CONFIG_OK = 0
EXIT_CODE_NOT_READY = 1
EXIT_CODE_MANUAL_ACTION = 2
EXIT_CODE_HOST_VALIDATION_REQUIRED = 3


@dataclass
class PreflightItem:
    status: str  # "PASS" | "WARN" | "FAIL" | "NOT VERIFIED" | "UNSUPPORTED"
    label: str
    detail: str
    mandatory: bool = False  # True quando controle obrigatório não confirmado impede código 0 de prontidão
    scope: str = "configuration"  # "configuration" | "host" | "platform" | "advisory"


def classify_preflight_result(
    items: list[PreflightItem],
    *,
    validation_scope: str | None = None,
    require_host_ready: bool = False,
) -> dict[str, Any]:
    """Classifica as verificações com distinção explícita entre escopo administrativo e aprovação física do host.

    Códigos de saída documentados:
    - 0 (`READY FOR CONTROLLED DEPLOYMENT`): todos os checks de configuração e do host de destino confirmados (`local-host` ou `remote-host` verificado).
    - 0 (`CONFIGURATION VALIDATED` + `HOST VALIDATION REQUIRED`): no escopo administrativo `configuration` (quando `require_host_ready=False`), indicando claramente que o host físico NÃO foi validado.
    - 1 (`NOT READY`): há ao menos um `[FAIL]`.
    - 2 (`MANUAL ACTION REQUIRED`): há controle obrigatório (`mandatory=True`) sem confirmação.
    - 3 (`HOST VALIDATION REQUIRED`): host de destino não validado em `remote-host` sem sonda autorizada, ou quando `require_host_ready=True`.
    """
    if validation_scope is not None and validation_scope not in VALID_VALIDATION_SCOPES:
        raise ValueError(
            f"Escopo de validação inválido: {validation_scope!r}. Use {', '.join(VALID_VALIDATION_SCOPES)}."
        )

    has_fail = any(it.status == "FAIL" for it in items)
    if has_fail:
        return {
            "verdict": VERDICT_NOT_READY,
            "exit_code": EXIT_CODE_NOT_READY,
            "configuration_validated": False,
            "host_validated": False,
            "ready_for_controlled_deployment": False,
            "validation_scope": validation_scope or "configuration",
        }

    has_mandatory_unconfirmed = any(
        it.mandatory and it.status in ("UNSUPPORTED", "NOT VERIFIED", "WARN")
        for it in items
    )
    if has_mandatory_unconfirmed:
        return {
            "verdict": VERDICT_MANUAL_ACTION,
            "exit_code": EXIT_CODE_MANUAL_ACTION,
            "configuration_validated": False,
            "host_validated": False,
            "ready_for_controlled_deployment": False,
            "validation_scope": validation_scope or "configuration",
        }

    has_unverified = any(it.status in ("NOT VERIFIED", "UNSUPPORTED") for it in items)
    host_items = [it for it in items if it.scope == "host"]
    host_validated = bool(host_items) and all(it.status == "PASS" for it in host_items)

    if validation_scope == "configuration":
        exit_code = EXIT_CODE_HOST_VALIDATION_REQUIRED if require_host_ready else EXIT_CODE_READY_OR_CONFIG_OK
        return {
            "verdict": VERDICT_CONFIGURATION_VALIDATED,
            "exit_code": exit_code,
            "configuration_validated": True,
            "host_validated": False,
            "ready_for_controlled_deployment": False,
            "validation_scope": "configuration",
        }

    if validation_scope == "remote-host":
        if has_unverified or not host_validated:
            return {
                "verdict": VERDICT_HOST_VALIDATION,
                "exit_code": EXIT_CODE_HOST_VALIDATION_REQUIRED,
                "configuration_validated": True,
                "host_validated": False,
                "ready_for_controlled_deployment": False,
                "validation_scope": "remote-host",
            }
        return {
            "verdict": VERDICT_READY,
            "exit_code": EXIT_CODE_READY_OR_CONFIG_OK,
            "configuration_validated": True,
            "host_validated": True,
            "ready_for_controlled_deployment": True,
            "validation_scope": "remote-host",
        }

    if validation_scope == "local-host":
        if has_unverified or not host_validated:
            return {
                "verdict": VERDICT_HOST_VALIDATION,
                "exit_code": EXIT_CODE_HOST_VALIDATION_REQUIRED,
                "configuration_validated": True,
                "host_validated": False,
                "ready_for_controlled_deployment": False,
                "validation_scope": "local-host",
            }
        return {
            "verdict": VERDICT_READY,
            "exit_code": EXIT_CODE_READY_OR_CONFIG_OK,
            "configuration_validated": True,
            "host_validated": True,
            "ready_for_controlled_deployment": True,
            "validation_scope": "local-host",
        }

    # Modo legado sem validation_scope explícito (ex.: Coolify preflight)
    has_host_or_unverified = any(
        it.status in ("NOT VERIFIED", "UNSUPPORTED", "WARN")
        for it in items
    )
    if has_host_or_unverified:
        return {
            "verdict": VERDICT_HOST_VALIDATION,
            "exit_code": EXIT_CODE_HOST_VALIDATION_REQUIRED if require_host_ready else EXIT_CODE_READY_OR_CONFIG_OK,
            "configuration_validated": True,
            "host_validated": False,
            "ready_for_controlled_deployment": False,
            "validation_scope": "legacy",
        }

    return {
        "verdict": VERDICT_READY,
        "exit_code": EXIT_CODE_READY_OR_CONFIG_OK,
        "configuration_validated": True,
        "host_validated": True,
        "ready_for_controlled_deployment": True,
        "validation_scope": "legacy",
    }


def classify_preflight_verdict(
    items: list[PreflightItem],
    *,
    validation_scope: str | None = None,
    require_host_ready: bool = False,
) -> tuple[str, int]:
    """Retorna `(verdict, exit_code)` usando `classify_preflight_result`."""
    res = classify_preflight_result(
        items,
        validation_scope=validation_scope,
        require_host_ready=require_host_ready,
    )
    return str(res["verdict"]), int(res["exit_code"])


def format_preflight_report(
    items: list[PreflightItem],
    *,
    title: str = "BUCKETOWS — PREFLIGHT DE IMPLANTAÇÃO",
    validation_scope: str | None = None,
    require_host_ready: bool = False,
) -> tuple[str, int]:
    """Formata relatório preflight e calcula código de saída conforme escopo e criticidade."""
    lines = ["", title]
    if validation_scope:
        lines.append(f"Escopo de validação: {validation_scope}")
    lines.append("")
    for it in items:
        tag = f"[{it.status}]"
        req_suffix = " (OBRIGATÓRIO)" if it.mandatory and it.status != "PASS" else ""
        lines.append(f"{tag:<14} {it.label}{req_suffix} — {it.detail}")
    lines.append("")

    res = classify_preflight_result(
        items,
        validation_scope=validation_scope,
        require_host_ready=require_host_ready,
    )
    verdict = str(res["verdict"])
    code = int(res["exit_code"])
    if verdict == VERDICT_NOT_READY:
        lines.append(f"Resultado: {VERDICT_NOT_READY} (código={code}; corrija os itens [FAIL] antes de subir a stack)")
    elif verdict == VERDICT_MANUAL_ACTION:
        lines.append(
            f"Resultado: {VERDICT_MANUAL_ACTION} (código={code}; controle obrigatório não confirmado automaticamente; "
            "confira no painel/ambiente antes do deploy)"
        )
    elif verdict == VERDICT_CONFIGURATION_VALIDATED:
        lines.append(
            f"Resultado: {VERDICT_CONFIGURATION_VALIDATED} | {VERDICT_HOST_VALIDATION} "
            f"(código={code}; validação exclusivamente administrativa — NÃO aprova disco/Docker/GPU no host destino)"
        )
    elif verdict == VERDICT_HOST_VALIDATION:
        lines.append(
            f"Resultado: {VERDICT_HOST_VALIDATION} ({VERDICT_CONFIGURATION_VALIDATED}; "
            f"código={code}; conclua as verificações no host de destino listadas em [WARN]/[NOT VERIFIED])"
        )
    else:
        lines.append(f"Resultado: {VERDICT_READY} (código={code}; configuração e host verificados)")
    return "\n".join(lines), code

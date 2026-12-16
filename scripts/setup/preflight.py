"""Motor genérico de preflight e relatório objetivo de prontidão (PASS/WARN/FAIL/NOT VERIFIED/UNSUPPORTED)."""

from __future__ import annotations

from dataclasses import dataclass

VERDICT_NOT_READY = "NOT READY"
VERDICT_MANUAL_ACTION = "MANUAL ACTION REQUIRED"
VERDICT_HOST_VALIDATION = "HOST VALIDATION REQUIRED"
VERDICT_CONFIGURATION_VALIDATED = "CONFIGURATION VALIDATED"
VERDICT_READY = "READY FOR CONTROLLED DEPLOYMENT"


@dataclass
class PreflightItem:
    status: str  # "PASS" | "WARN" | "FAIL" | "NOT VERIFIED" | "UNSUPPORTED"
    label: str
    detail: str
    mandatory: bool = False  # True quando controle obrigatório não confirmado impede código 0 de prontidão


def classify_preflight_verdict(items: list[PreflightItem]) -> tuple[str, int]:
    """Classifica o conjunto de verificações nos estados semânticos oficiais.

    Semântica dos estados:
    - NOT READY (exit 1): há ao menos um item `[FAIL]` (violação de segurança, contrato ou parâmetro inválido).
    - MANUAL ACTION REQUIRED (exit 2): nenhum `[FAIL]`, mas controle obrigatório da plataforma/painel
      está `[UNSUPPORTED]` ou `[NOT VERIFIED]` (ex.: Auto Deploy ou Preview sem evidência explícita).
    - HOST VALIDATION REQUIRED (exit 0): toda a configuração e política da API/Compose foram validadas,
      restando apenas verificações dependentes do servidor físico de destino ou valores trancados na API.
    - READY FOR CONTROLLED DEPLOYMENT (exit 0): todas as checagens aplicáveis e obrigatórias confirmadas.
    """
    has_fail = any(it.status == "FAIL" for it in items)
    if has_fail:
        return VERDICT_NOT_READY, 1

    has_mandatory_unconfirmed = any(
        it.mandatory and it.status in ("UNSUPPORTED", "NOT VERIFIED", "WARN")
        for it in items
    )
    if has_mandatory_unconfirmed:
        return VERDICT_MANUAL_ACTION, 2

    has_host_or_unverified = any(
        it.status in ("NOT VERIFIED", "UNSUPPORTED", "WARN")
        for it in items
    )
    if has_host_or_unverified:
        return VERDICT_HOST_VALIDATION, 0

    return VERDICT_READY, 0


def format_preflight_report(
    items: list[PreflightItem],
    *,
    title: str = "BUCKETOWS — PREFLIGHT DE IMPLANTAÇÃO",
) -> tuple[str, int]:
    """Formata relatório preflight e calcula código de saída conforme criticidade dos controles."""
    lines = ["", title, ""]
    for it in items:
        tag = f"[{it.status}]"
        req_suffix = " (OBRIGATÓRIO)" if it.mandatory and it.status != "PASS" else ""
        lines.append(f"{tag:<14} {it.label}{req_suffix} — {it.detail}")
    lines.append("")

    verdict, code = classify_preflight_verdict(items)
    if verdict == VERDICT_NOT_READY:
        lines.append(f"Resultado: {VERDICT_NOT_READY} (corrija os itens [FAIL] antes de subir a stack)")
    elif verdict == VERDICT_MANUAL_ACTION:
        lines.append(
            f"Resultado: {VERDICT_MANUAL_ACTION} (controle obrigatório não confirmado automaticamente; "
            "confira no painel/ambiente antes do deploy)"
        )
    elif verdict == VERDICT_HOST_VALIDATION:
        lines.append(
            f"Resultado: {VERDICT_HOST_VALIDATION} ({VERDICT_CONFIGURATION_VALIDATED}; "
            "conclua as verificações no host de destino listadas em [WARN]/[NOT VERIFIED])"
        )
    else:
        lines.append(f"Resultado: {VERDICT_READY}")
    return "\n".join(lines), code

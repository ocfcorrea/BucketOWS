"""Motor genérico de preflight e relatório objetivo de prontidão (PASS/WARN/FAIL/NOT VERIFIED/UNSUPPORTED)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class PreflightItem:
    status: str  # "PASS" | "WARN" | "FAIL" | "NOT VERIFIED" | "UNSUPPORTED"
    label: str
    detail: str


def format_preflight_report(
    items: list[PreflightItem],
    *,
    title: str = "BUCKETOWS — PREFLIGHT DE IMPLANTAÇÃO",
) -> tuple[str, int]:
    """Formata relatório preflight e calcula código de saída (1 se houver qualquer FAIL)."""
    lines = ["", title, ""]
    has_fail = False
    for it in items:
        if it.status == "FAIL":
            has_fail = True
        tag = f"[{it.status}]"
        lines.append(f"{tag:<14} {it.label} — {it.detail}")
    lines.append("")
    if has_fail:
        lines.append("Resultado: NOT READY (corrija os itens [FAIL] antes de subir a stack)")
        return "\n".join(lines), 1
    lines.append("Resultado: READY FOR CONTROLLED DEPLOYMENT (confirme avisos [WARN]/[NOT VERIFIED])")
    return "\n".join(lines), 0

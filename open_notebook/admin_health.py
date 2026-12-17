"""Sondas reais de saúde operacional (timeout curto, sem privilégios de host).

Cada sonda retorna um dicionário padronizado:
``status`` ∈ {"available", "degraded", "unavailable", "disabled", "unknown"},
``checked_at`` (UTC ISO), ``latency_ms`` (quando medido), ``source`` e ``detail``.
"""

from __future__ import annotations

import asyncio
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _result(
    status: str,
    *,
    source: str,
    detail: str,
    latency_ms: Optional[float] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "status": status,
        "source": source,
        "detail": detail,
        "checked_at": _now_iso(),
        "latency_ms": round(latency_ms, 2) if latency_ms is not None else None,
    }
    if extra:
        out.update(extra)
    return out


async def probe_database(backend: Any, timeout: float = 2.0) -> Dict[str, Any]:
    if backend is None:
        return _result("disabled", source="surreal", detail="Backend persistente não configurado (modo memória/teste).")
    started = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(backend.health_check), timeout=timeout)
    except asyncio.TimeoutError:
        return _result("unavailable", source="surreal", detail=f"Timeout de {timeout:.1f}s ao consultar SurrealDB.")
    except Exception as exc:  # pragma: no cover - falha de rede/DB
        return _result("unavailable", source="surreal", detail=f"Falha ao consultar SurrealDB: {type(exc).__name__}.")
    latency = (time.perf_counter() - started) * 1000.0
    if ok:
        return _result("available", source="surreal", detail="Respondeu a RETURN 1.", latency_ms=latency)
    return _result("unavailable", source="surreal", detail="SurrealDB não respondeu ao health check.", latency_ms=latency)


async def probe_ollama(
    base_url: Optional[str] = None, timeout: float = 2.0
) -> Dict[str, Any]:
    url = (base_url or os.environ.get("OLLAMA_URL") or os.environ.get("OLLAMA_BASE_URL") or "http://bucketows-ollama:11434").rstrip("/")
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.get(f"{url}/api/tags")
        latency = (time.perf_counter() - started) * 1000.0
    except httpx.TimeoutException:
        return _result("unavailable", source=url, detail=f"Timeout de {timeout:.1f}s ao consultar Ollama.")
    except Exception as exc:
        return _result("unavailable", source=url, detail=f"Falha de conexão ao Ollama: {type(exc).__name__}.")
    if resp.status_code == 200:
        models: list[str] = []
        try:
            payload = resp.json()
            models = [str(m.get("name")) for m in payload.get("models", []) if m.get("name")]
        except Exception:
            pass
        return _result(
            "available",
            source=url,
            detail=f"Ollama respondeu 200 com {len(models)} modelo(s).",
            latency_ms=latency,
            extra={"models_count": len(models), "model_names": models[:50]},
        )
    return _result(
        "degraded",
        source=url,
        detail=f"Ollama respondeu HTTP {resp.status_code}.",
        latency_ms=latency,
    )


async def probe_egress(timeout: float = 2.0) -> Dict[str, Any]:
    url = (os.environ.get("EGRESS_GATEWAY_URL") or "").strip()
    if not url:
        return _result("disabled", source="egress-gateway", detail="EGRESS_GATEWAY_URL não configurado.")
    target = f"{url.rstrip('/')}/health"
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.get(target)
        latency = (time.perf_counter() - started) * 1000.0
    except httpx.TimeoutException:
        return _result("unavailable", source=target, detail=f"Timeout de {timeout:.1f}s ao consultar egress gateway.")
    except Exception as exc:
        return _result("unavailable", source=target, detail=f"Falha de conexão ao egress gateway: {type(exc).__name__}.")
    if resp.status_code == 200:
        return _result("available", source=target, detail="Gateway de egress saudável.", latency_ms=latency)
    return _result("degraded", source=target, detail=f"Egress gateway respondeu HTTP {resp.status_code}.", latency_ms=latency)


async def probe_clamav(quarantine: Any, timeout: float = 3.0) -> Dict[str, Any]:
    clam = getattr(quarantine, "clamav", None)
    if clam is None:
        return _result("disabled", source="clamav", detail="Cliente ClamAV não configurado nesta instância.")
    started = time.perf_counter()
    try:
        ok, detail = await asyncio.wait_for(asyncio.to_thread(clam.ping_and_version), timeout=timeout)
        latency = (time.perf_counter() - started) * 1000.0
    except asyncio.TimeoutError:
        return _result("unavailable", source=f"{getattr(clam, 'host', 'clamav')}:{getattr(clam, 'port', 3310)}", detail=f"Timeout de {timeout:.1f}s ao consultar ClamAV.")
    except Exception as exc:
        return _result("unavailable", source=f"{getattr(clam, 'host', 'clamav')}:{getattr(clam, 'port', 3310)}", detail=f"ClamAV indisponível: {type(exc).__name__}.")
    source = f"{getattr(clam, 'host', 'clamav')}:{getattr(clam, 'port', 3310)}"
    if ok:
        return _result("available", source=source, detail=f"ClamAV operante ({detail}).", latency_ms=latency)
    return _result("degraded", source=source, detail=f"ClamAV respondeu de forma degradada: {detail}", latency_ms=latency)


async def probe_storage(storage: Any) -> Dict[str, Any]:
    try:
        report = await asyncio.to_thread(storage.storage_report)
    except Exception as exc:
        return _result("unknown", source="vault", detail=f"Não foi possível medir o armazenamento: {type(exc).__name__}.")
    areas = report.get("areas", [])
    writable = [a for a in areas if a.get("writable")]
    if any(not a.get("available") for a in writable):
        return _result(
            "unavailable",
            source="vault",
            detail="Área gravável do vault indisponível: " + ", ".join(report.get("unavailable_areas", [])),
            extra={"report": report},
        )
    critical = report.get("critical_areas", [])
    if critical:
        return _result("degraded", source="vault", detail="Área em condição crítica: " + ", ".join(critical), extra={"report": report})
    worst_level = "ok"
    order = {"ok": 0, "warning": 1, "alert": 2, "critical": 3}
    for fs in report.get("filesystems", []):
        if order.get(fs.get("level", "ok"), 0) > order.get(worst_level, 0):
            worst_level = fs.get("level", "ok")
    status = "available" if worst_level == "ok" else "degraded"
    return _result(status, source="vault", detail=f"Filesystems do vault: {worst_level}.", extra={"report": report})


def probe_workers(rt: Any, timeout: float = 2.0) -> Dict[str, Dict[str, Any]]:
    """Deriva estado de worker/transcriber a partir de heartbeats de jobs em execução.

    Não há acesso ao Docker Engine: quando não existem jobs em execução não é possível
    comprovar que o worker está ativo (retorna ``unknown``); quando há jobs ``running``
    com ``lease_until`` no futuro e ``updated_at`` recente, o respectivo tipo é
    reportado como ``available``.
    """
    now = datetime.now(timezone.utc)
    heartbeat_max_age_s = float(os.environ.get("HEALTH_HEARTBEAT_MAX_AGE_SECONDS", "180") or "180")
    out = {
        "worker": _result("unknown", source="processing_job", detail="Sem jobs de ingestão em execução para comprovar heartbeat."),
        "transcriber": _result("unknown", source="processing_job", detail="Sem jobs de transcrição em execução para comprovar heartbeat."),
    }
    try:
        jobs = rt.queue.list_jobs(status=None, limit=None)
    except Exception as exc:
        out["worker"] = _result("unknown", source="processing_job", detail=f"Não foi possível consultar a fila: {type(exc).__name__}.")
        out["transcriber"] = _result("unknown", source="processing_job", detail=f"Não foi possível consultar a fila: {type(exc).__name__}.")
        return out
    running = [j for j in jobs if getattr(getattr(j, "status", None), "value", str(j.status)) == "running"]
    for kind in ("worker", "transcriber"):
        matched = [
            j
            for j in running
            if ((j.job_type == "transcribe_media") if kind == "transcriber" else (j.job_type != "transcribe_media"))
        ]
        if not matched:
            continue
        fresh = []
        for j in matched:
            lease_ok = j.lease_until is not None and (
                (j.lease_until if j.lease_until.tzinfo else j.lease_until.replace(tzinfo=timezone.utc)) > now
            )
            updated = j.updated_at if j.updated_at.tzinfo else j.updated_at.replace(tzinfo=timezone.utc)
            age = (now - updated).total_seconds()
            if lease_ok and age <= heartbeat_max_age_s:
                fresh.append(j)
        if fresh:
            out[kind] = _result(
                "available",
                source="processing_job",
                detail=f"{len(fresh)} job(s) com heartbeat recente.",
                extra={"running_with_fresh_heartbeat": len(fresh), "running_total": len(matched)},
            )
        else:
            out[kind] = _result(
                "degraded",
                source="processing_job",
                detail=f"{len(matched)} job(s) em execução sem heartbeat válido/recente.",
                extra={"running_with_fresh_heartbeat": 0, "running_total": len(matched)},
            )
    return out


def probe_backup(rt: Any) -> Dict[str, Any]:
    max_age = max(1, int(os.environ.get("BACKUP_MAX_AGE_HOURS", "36") or "36"))
    try:
        health = rt.backup.evaluate_backup_health(max_age_hours=max_age)
    except Exception as exc:
        return _result("unknown", source="backup", detail=f"Não foi possível avaliar backup: {type(exc).__name__}.")
    enabled = bool(health.get("backup_enabled"))
    if not enabled:
        return _result("disabled", source="backup", detail="BACKUP_ENABLED=false.", extra={"health": health})
    if health.get("latest_attempt_failed") and health.get("backup_stale"):
        return _result("unavailable", source="backup", detail="Última tentativa de backup falhou e o backup está vencido.", extra={"health": health})
    if health.get("backup_stale"):
        return _result("degraded", source="backup", detail="Backup vencido ou sem snapshot confirmado recente.", extra={"health": health})
    return _result("available", source="backup", detail="Backup recente e confirmado.", extra={"health": health})


def probe_api() -> Dict[str, Any]:
    return _result("available", source="fastapi", detail="API respondeu esta requisição autenticada.")


def probe_frontend() -> Dict[str, Any]:
    return _result(
        "unknown",
        source="frontend",
        detail="Não verificável diretamente pela API (sem URL interna configurada/acesso ao proxy).",
    )


def aggregate_status(components: Dict[str, Dict[str, Any]]) -> str:
    """Agregação conservadora: unavailable > degraded > available; unknown/disabled não derrubam."""
    statuses = [c.get("status") for c in components.values()]
    if any(s == "unavailable" for s in statuses):
        return "unavailable"
    if any(s == "degraded" for s in statuses):
        return "degraded"
    if any(s == "available" for s in statuses):
        return "available"
    return "unknown"


async def build_health_report(rt: Any) -> Dict[str, Any]:
    """Executa todas as sondas em paralelo com timeouts curtos."""
    db_task = probe_database(rt.backend)
    ollama_task = probe_ollama()
    egress_task = probe_egress()
    clam_task = probe_clamav(rt.quarantine)
    storage_task = probe_storage(rt.storage)
    workers = await asyncio.to_thread(probe_workers, rt)
    backup = probe_backup(rt)
    db, ollama, egress, clam, storage = await asyncio.gather(
        db_task, ollama_task, egress_task, clam_task, storage_task
    )
    components: Dict[str, Any] = {
        "api": probe_api(),
        "database": db,
        "ollama": ollama,
        "clamav": clam,
        "worker": workers["worker"],
        "transcriber": workers["transcriber"],
        "storage": storage,
        "egress": egress,
        "backup": backup,
        "frontend": probe_frontend(),
    }
    return {
        "status": aggregate_status(components),
        "checked_at": _now_iso(),
        "components": components,
    }

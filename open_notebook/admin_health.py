"""Sondas reais de saúde operacional (timeout curto, sem privilégios de host).

Cada sonda retorna um dicionário padronizado:
``status`` ∈ {"available", "degraded", "unavailable", "disabled", "unknown"},
``checked_at`` (UTC ISO), ``latency_ms`` (quando medido), ``source`` e ``detail``.

As sondas rodam em paralelo e independentes; uma dependência lenta ou com erro
não impede o relatório dos componentes que concluíram.
"""

from __future__ import annotations

import asyncio
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from open_notebook.availability import (
    ExecutorDeadlineExceeded,
    ExecutorSaturatedError,
    run_bounded,
)

DEFAULT_PROBE_TIMEOUT_SECONDS = 2.5


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_of(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _result(
    status: str,
    *,
    source: str,
    detail: str,
    latency_ms: Optional[float] = None,
    extra: Optional[Dict[str, Any]] = None,
    checked_at: Optional[str] = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "status": status,
        "source": source,
        "detail": detail,
        "checked_at": checked_at or _now_iso(),
        "latency_ms": round(latency_ms, 2) if latency_ms is not None else None,
    }
    if extra:
        out.update(extra)
    return out


def _probe_timeout() -> float:
    try:
        return max(0.5, float(os.environ.get("HEALTH_PROBE_TIMEOUT_SECONDS", str(DEFAULT_PROBE_TIMEOUT_SECONDS))))
    except ValueError:
        return DEFAULT_PROBE_TIMEOUT_SECONDS


async def probe_database(backend: Any, timeout: float = 2.0) -> Dict[str, Any]:
    if backend is None:
        return _result("disabled", source="surreal", detail="Backend persistente não configurado (modo memória/teste).")
    started = time.perf_counter()
    try:
        ok = await run_bounded("health", backend.health_check, timeout=timeout)
    except (asyncio.TimeoutError, ExecutorDeadlineExceeded):
        return _result("unavailable", source="surreal", detail=f"Timeout de {timeout:.1f}s ao consultar SurrealDB.")
    except ExecutorSaturatedError:
        return _result("unavailable", source="surreal", detail="Executor de sondas saturado; SurrealDB não verificado.")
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
    if resp.status_code != 200:
        return _result(
            "degraded",
            source=url,
            detail=f"Ollama respondeu HTTP {resp.status_code}.",
            latency_ms=latency,
        )
    # Resposta 200 só é considerada disponível se o corpo for JSON válido no formato /api/tags
    try:
        payload = resp.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("models"), list):
            raise ValueError("formato inválido")
        models = [str(m.get("name")) for m in payload.get("models") or [] if isinstance(m, dict) and m.get("name")]
    except Exception:
        return _result(
            "degraded",
            source=url,
            detail="Ollama respondeu 200 com corpo inválido em /api/tags (esperado JSON com lista 'models').",
            latency_ms=latency,
        )
    return _result(
        "available",
        source=url,
        detail=f"Ollama respondeu 200 com {len(models)} modelo(s).",
        latency_ms=latency,
        extra={"models_count": len(models), "model_names": models[:50]},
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
    source = f"{getattr(clam, 'host', 'clamav')}:{getattr(clam, 'port', 3310)}"
    started = time.perf_counter()
    try:
        ok, detail = await run_bounded("health", clam.ping_and_version, timeout=timeout)
        latency = (time.perf_counter() - started) * 1000.0
    except (asyncio.TimeoutError, ExecutorDeadlineExceeded):
        return _result("unavailable", source=source, detail=f"Timeout de {timeout:.1f}s ao consultar ClamAV.")
    except ExecutorSaturatedError:
        return _result("unavailable", source=source, detail="Executor de sondas saturado; ClamAV não verificado.")
    except Exception as exc:
        return _result("unavailable", source=source, detail=f"ClamAV indisponível: {type(exc).__name__}.")
    if ok:
        return _result("available", source=source, detail=f"ClamAV operante ({detail}).", latency_ms=latency)
    return _result("degraded", source=source, detail=f"ClamAV respondeu de forma degradada: {detail}", latency_ms=latency)


async def probe_storage(storage: Any, timeout: float = 3.0) -> Dict[str, Any]:
    try:
        report = await run_bounded(
            "health",
            lambda: storage.storage_report(include_logical=False),
            timeout=timeout,
        )
    except (asyncio.TimeoutError, ExecutorDeadlineExceeded):
        return _result("unknown", source="vault", detail=f"Timeout de {timeout:.1f}s ao medir o armazenamento.")
    except ExecutorSaturatedError:
        return _result("unknown", source="vault", detail="Executor de sondas saturado; armazenamento não medido.")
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


def probe_workers(
    rt: Any, timeout: float = 2.0, *, now_fn: Optional[Any] = None
) -> Dict[str, Dict[str, Any]]:
    """Deriva estado de worker/transcriber a partir de heartbeats de jobs em execução.

    Consulta apenas jobs ``running`` diretamente na fila/banco (sem carregar todo o histórico).
    Captura o instante de referência APÓS a consulta e o usa tanto na classificação dos leases
    quanto no ``checked_at`` do componente.
    """
    heartbeat_max_age_s = float(os.environ.get("HEALTH_HEARTBEAT_MAX_AGE_SECONDS", "180") or "180")
    try:
        running = rt.queue.list_running_jobs()
    except Exception as exc:
        checked = _now_iso()
        return {
            "worker": _result("unknown", source="processing_job", detail=f"Não foi possível consultar a fila: {type(exc).__name__}.", checked_at=checked),
            "transcriber": _result("unknown", source="processing_job", detail=f"Não foi possível consultar a fila: {type(exc).__name__}.", checked_at=checked),
        }
    now = now_fn() if now_fn is not None else datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    checked = _iso_of(now)
    out: Dict[str, Dict[str, Any]] = {
        "worker": _result("unknown", source="processing_job", detail="Sem jobs de ingestão em execução para comprovar heartbeat.", checked_at=checked),
        "transcriber": _result("unknown", source="processing_job", detail="Sem jobs de transcrição em execução para comprovar heartbeat.", checked_at=checked),
    }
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
            lease_until = j.lease_until
            lease_ok = lease_until is not None and (
                (lease_until if lease_until.tzinfo else lease_until.replace(tzinfo=timezone.utc)) > now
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
                checked_at=checked,
            )
        else:
            out[kind] = _result(
                "degraded",
                source="processing_job",
                detail=f"{len(matched)} job(s) em execução sem heartbeat válido/recente.",
                extra={"running_with_fresh_heartbeat": 0, "running_total": len(matched)},
                checked_at=checked,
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
    # Disponibilidade atual do repositório é avaliada separadamente da idade do snapshot
    if health.get("repository_available") is False:
        return _result(
            "unavailable",
            source="backup",
            detail="Repositório Restic inacessível no momento (mesmo com snapshot recente confirmado).",
            extra={"health": health},
        )
    if health.get("latest_attempt_failed") and health.get("backup_stale"):
        return _result("unavailable", source="backup", detail="Última tentativa de backup falhou e o backup está vencido.", extra={"health": health})
    if health.get("latest_attempt_failed"):
        return _result("degraded", source="backup", detail="Última tentativa de backup falhou.", extra={"health": health})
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


async def _run_probe(name: str, coro: Any, timeout: float, source: str) -> Dict[str, Any]:
    """Executa uma sonda com limite de tempo próprio; falhas/timeout não derrubam o relatório."""
    try:
        return await asyncio.wait_for(coro, timeout=timeout)
    except asyncio.TimeoutError:
        return _result("unavailable", source=source, detail=f"Sonda '{name}' excedeu o tempo limite de {timeout:.1f}s.")
    except Exception as exc:
        return _result("unknown", source=source, detail=f"Falha na sonda '{name}': {type(exc).__name__}.")


async def build_health_report(rt: Any) -> Dict[str, Any]:
    """Executa todas as sondas concomitantemente, cada uma com prazo próprio."""
    timeout = _probe_timeout()

    async def workers_probe() -> Dict[str, Dict[str, Any]]:
        return await run_bounded("health", probe_workers, rt, timeout=timeout)

    async def backup_probe() -> Dict[str, Any]:
        return await run_bounded("health", probe_backup, rt, timeout=timeout)

    async def frontend_probe() -> Dict[str, Any]:
        return probe_frontend()

    db, ollama, egress, clam, storage = await asyncio.gather(
        _run_probe("database", probe_database(rt.backend, timeout=timeout), timeout, "surreal"),
        _run_probe("ollama", probe_ollama(timeout=timeout), timeout, "ollama"),
        _run_probe("egress", probe_egress(timeout=timeout), timeout, "egress-gateway"),
        _run_probe("clamav", probe_clamav(rt.quarantine, timeout=max(timeout, 3.0)), timeout + 1.0, "clamav"),
        _run_probe("storage", probe_storage(rt.storage, timeout=timeout), timeout + 0.5, "vault"),
    )
    workers_res, backup_res, frontend = await asyncio.gather(
        _run_probe(
            "workers",
            workers_probe(),
            timeout,
            "processing_job",
        ),
        _run_probe("backup", backup_probe(), timeout, "backup"),
        _run_probe("frontend", frontend_probe(), timeout, "frontend"),
    )
    if isinstance(workers_res, dict) and "worker" in workers_res and "transcriber" in workers_res:
        worker_comp = workers_res["worker"]
        transcriber_comp = workers_res["transcriber"]
    elif isinstance(workers_res, dict) and workers_res.get("status") in ("unavailable", "unknown"):
        worker_comp = workers_res
        transcriber_comp = workers_res
    else:
        worker_comp = _result("unknown", source="processing_job", detail="Sonda de workers indisponível.")
        transcriber_comp = _result("unknown", source="processing_job", detail="Sonda de transcriber indisponível.")
    components: Dict[str, Any] = {
        "api": probe_api(),
        "database": db,
        "ollama": ollama,
        "clamav": clam,
        "worker": worker_comp,
        "transcriber": transcriber_comp,
        "storage": storage,
        "egress": egress,
        "backup": backup_res,
        "frontend": frontend,
    }
    unknown_components: List[str] = [k for k, v in components.items() if v.get("status") == "unknown"]
    unavailable_components: List[str] = [k for k, v in components.items() if v.get("status") == "unavailable"]
    degraded_components: List[str] = [k for k, v in components.items() if v.get("status") == "degraded"]
    disabled_components: List[str] = [k for k, v in components.items() if v.get("status") == "disabled"]
    return {
        "status": aggregate_status(components),
        "checked_at": _now_iso(),
        "components": components,
        "unknown_components": unknown_components,
        "unavailable_components": unavailable_components,
        "degraded_components": degraded_components,
        "disabled_components": disabled_components,
    }

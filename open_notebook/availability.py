"""Executor limitado e projeções públicas para disponibilidade (B08).

Sondas e leituras de prontidão podem bloquear no driver SurrealDB. Elas são executadas
em pools pequenos e limitados por semáforo, com timeout real e saturação fail-closed,
para que liveness e o event loop nunca sejam bloqueados por I/O síncrono lento.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Optional, Tuple


class ExecutorDeadlineExceeded(TimeoutError):
    """A operação bloqueante não concluiu dentro do prazo real."""


class ExecutorSaturatedError(RuntimeError):
    """Todos os slots do executor limitado estão ocupados (contenção)."""


_POOL_LOCK = threading.Lock()
_POOLS: Dict[str, Tuple[ThreadPoolExecutor, threading.BoundedSemaphore]] = {}

_DEFAULT_WORKERS = {
    "readiness": 2,
    "health": 4,
    "ops": 4,
}


def _pool_size(name: str) -> int:
    env_key = {
        "readiness": "READINESS_EXECUTOR_MAX_WORKERS",
        "health": "HEALTH_EXECUTOR_MAX_WORKERS",
        "ops": "OPS_EXECUTOR_MAX_WORKERS",
    }.get(name, "HEALTH_EXECUTOR_MAX_WORKERS")
    raw = os.environ.get(env_key, str(_DEFAULT_WORKERS.get(name, 4)))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = _DEFAULT_WORKERS.get(name, 4)
    return max(1, min(16, value))


def _get_pool(name: str) -> Tuple[ThreadPoolExecutor, threading.BoundedSemaphore]:
    with _POOL_LOCK:
        existing = _POOLS.get(name)
        if existing is not None:
            return existing
        size = _pool_size(name)
        pool = ThreadPoolExecutor(
            max_workers=size,
            thread_name_prefix=f"bucketows-{name}",
        )
        semaphore = threading.BoundedSemaphore(size)
        _POOLS[name] = (pool, semaphore)
        return pool, semaphore


def submit_bounded(
    pool_name: str,
    func: Callable[..., Any],
    *args: Any,
    **kwargs: Any,
) -> concurrent.futures.Future:
    """Submete trabalho a pool limitado e devolve o Future concorrente.

    O slot do semáforo é adquirido antes da submissão e devolvido exatamente uma vez:
    - no ``finally`` do trabalho que realmente inicia; ou
    - no callback de término do Future quando o trabalho é cancelado antes de iniciar.

    Assim timeouts/cancelamentos do chamador nunca vazam capacidade do pool.
    """
    pool, semaphore = _get_pool(pool_name)
    if not semaphore.acquire(blocking=False):
        raise ExecutorSaturatedError(
            f"Executor '{pool_name}' saturado; operação bloqueante rejeitada (fail-closed)."
        )
    release_lock = threading.Lock()
    released = False

    def _release_once() -> None:
        nonlocal released
        with release_lock:
            if released:
                return
            released = True
        semaphore.release()

    def _wrapped() -> Any:
        try:
            return func(*args, **kwargs)
        finally:
            _release_once()

    try:
        future = pool.submit(_wrapped)
    except BaseException:
        _release_once()
        raise
    future.add_done_callback(lambda _f: _release_once())
    return future


async def run_bounded(
    pool_name: str,
    func: Callable[..., Any],
    *args: Any,
    timeout: Optional[float] = None,
    **kwargs: Any,
) -> Any:
    """Executa bloqueio em pool limitado com prazo real e rejeição por saturação."""
    loop = asyncio.get_running_loop()
    concurrent_future = submit_bounded(pool_name, func, *args, **kwargs)
    future = asyncio.wrap_future(concurrent_future, loop=loop)
    if timeout is None:
        return await future
    effective_timeout = max(0.05, float(timeout))
    try:
        return await asyncio.wait_for(future, timeout=effective_timeout)
    except asyncio.TimeoutError as exc:
        raise ExecutorDeadlineExceeded(
            f"Operação no executor '{pool_name}' excedeu {effective_timeout:.2f}s."
        ) from exc


def readiness_timeout_seconds(override: Optional[float] = None) -> float:
    if override is not None:
        try:
            return max(0.05, min(30.0, float(override)))
        except (TypeError, ValueError):
            pass
    raw = os.environ.get("READINESS_TIMEOUT_SECONDS", "1.5")
    try:
        return max(0.05, min(30.0, float(raw)))
    except (TypeError, ValueError):
        return 1.5


def not_ready_payload(reason_code: str, reason: str) -> Dict[str, Any]:
    """Payload interno conservador (diagnóstico/admin), sem exceção bruta."""
    return {
        "status": "not_ready",
        "ready": False,
        "liveness": "alive",
        "read_available": False,
        "mutations_allowed": False,
        "schema_compatible": False,
        "schema_version": None,
        "maintenance_state": "unavailable",
        "migration_state": "unavailable",
        "outbox_available": False,
        "outbox_pending_count": None,
        "outbox_error": reason_code,
        "reason_code": reason_code,
        "reason": reason,
    }


def public_readiness_payload(payload: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Resposta pública mínima: sem schema, estados, contagens ou exceções internas."""
    data = payload if isinstance(payload, dict) else {}
    if bool(data.get("ready")):
        return {
            "status": "ready",
            "ready": True,
            "liveness": "alive",
        }
    raw_code = str(data.get("reason_code") or "")
    if "timeout" in raw_code:
        reason = "timeout"
    elif "saturat" in raw_code:
        reason = "saturated"
    else:
        reason = "not_ready"
    return {
        "status": "not_ready",
        "ready": False,
        "liveness": "alive",
        "reason_code": reason,
    }

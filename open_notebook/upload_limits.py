"""Limites canônicos de upload e quarentena do BucketOWS.

`MAX_UPLOAD_SIZE_MB` é a única fonte de verdade para o tamanho máximo de
arquivo enviado, aceitando valores entre 1 e 2000 MiB. Os limites do cliente
ClamAV e do multipart derivam desse contrato para evitar divergências.
"""

from __future__ import annotations

import math
import os

from loguru import logger

MIB = 1024 * 1024
DEFAULT_MAX_UPLOAD_SIZE_MB = 2000
MIN_MAX_UPLOAD_SIZE_MB = 1
MAX_MAX_UPLOAD_SIZE_MB = 2000
MULTIPART_OVERHEAD_BYTES = 4 * MIB
UPLOAD_CHUNK_SIZE_BYTES = 1 * MIB

# O ClamAV limita internamente um arquivo individual a 2 GiB (2 * 1024 MiB).
# 2000 MiB (2.097.152.000 bytes) permanece abaixo desse teto rígido.
CLAMAV_INTERNAL_MAX_FILE_BYTES = 2 * 1024 * MIB
CLAMAV_DEFAULT_MAX_STREAM_BYTES = MAX_MAX_UPLOAD_SIZE_MB * MIB
DEFAULT_CLAMAV_TIMEOUT_SECONDS = 600.0
DEFAULT_CLAMAV_CONNECT_TIMEOUT_SECONDS = 10.0


def _read_configured_upload_mb() -> float:
    raw = (
        os.environ.get("MAX_UPLOAD_SIZE_MB", "").strip()
        or os.environ.get("OPEN_NOTEBOOK_MAX_UPLOAD_SIZE_MB", "").strip()
    )
    if not raw:
        return float(DEFAULT_MAX_UPLOAD_SIZE_MB)
    try:
        value = float(raw)
    except (ValueError, OverflowError):
        value = float("nan")
    if (
        not math.isfinite(value)
        or value < MIN_MAX_UPLOAD_SIZE_MB
        or value > MAX_MAX_UPLOAD_SIZE_MB
    ):
        logger.warning(
            "MAX_UPLOAD_SIZE_MB={!r} inválido (permitido {}..{} MiB); usando padrão {} MiB",
            raw,
            MIN_MAX_UPLOAD_SIZE_MB,
            MAX_MAX_UPLOAD_SIZE_MB,
            DEFAULT_MAX_UPLOAD_SIZE_MB,
        )
        return float(DEFAULT_MAX_UPLOAD_SIZE_MB)
    return value


def get_max_upload_size_mb() -> int | float:
    """Retorna o limite configurado em MiB, já validado no intervalo 1..2000."""
    value = _read_configured_upload_mb()
    return int(value) if value.is_integer() else value


def get_max_upload_size_bytes() -> int:
    """Limite máximo exato de bytes por arquivo individual (sem overhead multipart)."""
    return int(_read_configured_upload_mb() * MIB)


def get_max_request_body_size_bytes() -> int:
    """Limite do corpo HTTP total, incluindo overhead multipart."""
    return get_max_upload_size_bytes() + MULTIPART_OVERHEAD_BYTES


def _read_positive_seconds(name: str, default: float, *, max_value: float = 3600.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except (ValueError, OverflowError):
        value = float("nan")
    if not math.isfinite(value) or value <= 0:
        logger.warning("{}={!r} inválido; usando padrão {}s", name, raw, default)
        return default
    return min(value, max_value)


def get_clamav_max_stream_bytes() -> int:
    """Limite de transmissão ao clamd, respeitando o teto interno de 2 GiB dele."""
    raw = os.environ.get("CLAMAV_MAX_STREAM_BYTES", "").strip()
    if not raw:
        return min(CLAMAV_DEFAULT_MAX_STREAM_BYTES, CLAMAV_INTERNAL_MAX_FILE_BYTES)
    try:
        value = int(raw)
    except (ValueError, OverflowError):
        value = 0
    if value <= 0:
        logger.warning("CLAMAV_MAX_STREAM_BYTES={!r} inválido; usando padrão", raw)
        return min(CLAMAV_DEFAULT_MAX_STREAM_BYTES, CLAMAV_INTERNAL_MAX_FILE_BYTES)
    if value > CLAMAV_INTERNAL_MAX_FILE_BYTES:
        logger.warning(
            "CLAMAV_MAX_STREAM_BYTES={} excede o limite interno de 2 GiB do ClamAV; ajustando para {}",
            value,
            CLAMAV_INTERNAL_MAX_FILE_BYTES,
        )
        return CLAMAV_INTERNAL_MAX_FILE_BYTES
    return value


def get_clamav_timeout_seconds() -> float:
    return _read_positive_seconds(
        "CLAMAV_TIMEOUT_SECONDS", DEFAULT_CLAMAV_TIMEOUT_SECONDS, max_value=86400.0
    )


def get_clamav_connect_timeout_seconds() -> float:
    return _read_positive_seconds(
        "CLAMAV_CONNECT_TIMEOUT_SECONDS", DEFAULT_CLAMAV_CONNECT_TIMEOUT_SECONDS, max_value=120.0
    )

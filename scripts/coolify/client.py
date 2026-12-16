"""Compatibilidade para cliente REST oficial Coolify em `scripts/setup/adapters/coolify.py`."""

from scripts.setup.adapters.coolify import (
    CoolifyAuthError,
    CoolifyClient,
    CoolifyClientError,
    CoolifyNotFoundError,
    CoolifyPartialApplyError,
    CoolifyPlanDriftError,
    CoolifyProtocolError,
    CoolifyValidationError,
    load_coolify_token,
    redact_sensitive,
)

__all__ = [
    "CoolifyAuthError",
    "CoolifyClient",
    "CoolifyClientError",
    "CoolifyNotFoundError",
    "CoolifyPartialApplyError",
    "CoolifyPlanDriftError",
    "CoolifyProtocolError",
    "CoolifyValidationError",
    "load_coolify_token",
    "redact_sensitive",
]

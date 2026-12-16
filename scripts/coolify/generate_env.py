"""Compatibilidade para geração segura e renderização Developer View em `scripts/setup/`."""

from scripts.setup.adapters.coolify import render_developer_view
from scripts.setup.environment import (
    HEADER_LABELS,
    EnvValidationError,
    build_env_bundle,
    format_env_value,
    normalize_legacy_aliases,
    validate_env_bundle,
    write_protected_env_file,
)
from scripts.setup.secrets import (
    ExistingSecretMissingError,
    generate_independent_secret,
)
from scripts.setup.secrets import (
    mask_secret_value as mask_value,
)

__all__ = [
    "EnvValidationError",
    "ExistingSecretMissingError",
    "HEADER_LABELS",
    "build_env_bundle",
    "format_env_value",
    "generate_independent_secret",
    "mask_value",
    "normalize_legacy_aliases",
    "render_developer_view",
    "validate_env_bundle",
    "write_protected_env_file",
]

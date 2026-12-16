"""Compatibilidade para schema declarativo canônico em `scripts/setup/schema.py`."""

from scripts.setup.schema import (
    ComposeVarUsage,
    default_repo_root,
    extract_compose_interpolations,
    load_application_defaults,
    load_variables_schema,
    parse_coolify_developer_view_text,
    parse_dockerfile_build_args,
    parse_dotenv_text,
    parse_env_file_vars,
    validate_schema_sync,
)

__all__ = [
    "ComposeVarUsage",
    "default_repo_root",
    "extract_compose_interpolations",
    "load_application_defaults",
    "load_variables_schema",
    "parse_coolify_developer_view_text",
    "parse_dockerfile_build_args",
    "parse_dotenv_text",
    "parse_env_file_vars",
    "validate_schema_sync",
]

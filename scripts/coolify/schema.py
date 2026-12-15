"""Carregamento e validação cruzada do schema declarativo Coolify com Compose, .env.example e Dockerfiles."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from open_notebook.security.secrets import INDEPENDENT_CREDENTIAL_NAMES
from scripts.validate_compose import parse_strict_yaml

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
INTERP_HEAD_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?::?([-?+])(.*))?$", re.DOTALL)
DOCKER_ARG_RE = re.compile(r"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)


@dataclass
class ComposeVarUsage:
    name: str
    required: bool = False
    defaults: set[str] = field(default_factory=set)
    nested_in: set[str] = field(default_factory=set)
    in_build_section: bool = False
    in_runtime_section: bool = False
    consumers: set[str] = field(default_factory=set)


def default_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def load_variables_schema(repo_root: Path | None = None) -> dict[str, Any]:
    root = repo_root or default_repo_root()
    path = root / "deploy" / "coolify" / "variables.schema.json"
    return dict(json.loads(path.read_text(encoding="utf-8")))


def load_application_defaults(repo_root: Path | None = None) -> dict[str, Any]:
    root = repo_root or default_repo_root()
    path = root / "deploy" / "coolify" / "application.defaults.json"
    return dict(json.loads(path.read_text(encoding="utf-8")))


def parse_env_file_vars(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        if ENV_NAME_RE.match(key):
            values[key] = val
    return values


def parse_dockerfile_build_args(docker_dir: Path) -> dict[str, set[str]]:
    args_by_file: dict[str, set[str]] = {}
    for dfile in sorted(docker_dir.glob("*.Dockerfile")):
        found: set[str] = set()
        for line in dfile.read_text(encoding="utf-8").splitlines():
            m = DOCKER_ARG_RE.match(line)
            if m:
                found.add(m.group(1))
        args_by_file[dfile.name] = found
    return args_by_file


def _find_balanced_expressions(text: str) -> list[str]:
    expressions: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i : i + 3] == "$${":
            i += 3
            continue
        if text[i : i + 2] == "${":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if text[j : j + 2] == "$${":
                    j += 3
                    continue
                if text[j : j + 2] == "${":
                    depth += 1
                    j += 2
                    continue
                if text[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if depth == 0:
                expressions.append(text[i + 2 : j])
                i = j + 1
                continue
        i += 1
    return expressions


def _walk_strings(node: Any) -> list[str]:
    out: list[str] = []
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, list):
        for item in node:
            out.extend(_walk_strings(item))
    elif isinstance(node, dict):
        for value in node.values():
            out.extend(_walk_strings(value))
    return out


def _record_expr(
    expr: str,
    usages: dict[str, ComposeVarUsage],
    *,
    service_name: str,
    in_build: bool,
    parent_var: str | None = None,
) -> None:
    m = INTERP_HEAD_RE.match(expr)
    if not m:
        return
    var_name, op, arg = m.groups()
    usage = usages.setdefault(var_name, ComposeVarUsage(name=var_name))
    usage.consumers.add(service_name)
    if in_build:
        usage.in_build_section = True
    else:
        usage.in_runtime_section = True
    if parent_var:
        usage.nested_in.add(parent_var)
    if op == "?":
        usage.required = True
    elif op == "-" and arg is not None:
        if "${" not in arg:
            usage.defaults.add(arg)
        for nested in _find_balanced_expressions(arg):
            _record_expr(
                nested,
                usages,
                service_name=service_name,
                in_build=in_build,
                parent_var=var_name,
            )


def extract_compose_interpolations(compose_path: Path) -> tuple[dict[str, ComposeVarUsage], dict[str, list[str]]]:
    data = parse_strict_yaml(compose_path)
    services = data.get("services") or {}
    usages: dict[str, ComposeVarUsage] = {}
    hardcoded_internal: dict[str, list[str]] = {}

    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        build_cfg = svc_cfg.get("build")
        if build_cfg is not None:
            for text in _walk_strings(build_cfg):
                for expr in _find_balanced_expressions(text):
                    _record_expr(expr, usages, service_name=str(svc_name), in_build=True)
            if isinstance(build_cfg, dict):
                args = build_cfg.get("args")
                if isinstance(args, list):
                    for item in args:
                        if "=" in str(item):
                            k = str(item).split("=", 1)[0].strip()
                            hardcoded_internal.setdefault(k, []).append(str(svc_name))
                elif isinstance(args, dict):
                    for k in args:
                        hardcoded_internal.setdefault(str(k), []).append(str(svc_name))

        runtime_cfg = {k: v for k, v in svc_cfg.items() if k != "build"}
        for text in _walk_strings(runtime_cfg):
            for expr in _find_balanced_expressions(text):
                _record_expr(expr, usages, service_name=str(svc_name), in_build=False)

        env_spec = svc_cfg.get("environment")
        if isinstance(env_spec, list):
            for item in env_spec:
                s = str(item)
                if "=" in s:
                    k, v = s.split("=", 1)
                    if "${" not in v:
                        hardcoded_internal.setdefault(k.strip(), []).append(str(svc_name))
        elif isinstance(env_spec, dict):
            for k, v in env_spec.items():
                if "${" not in str(v):
                    hardcoded_internal.setdefault(str(k).strip(), []).append(str(svc_name))

    return usages, hardcoded_internal


def validate_schema_sync(repo_root: Path | None = None) -> list[str]:
    root = repo_root or default_repo_root()
    errors: list[str] = []

    compose_path = root / "deploy" / "compose.coolify.yml"
    schema_path = root / "deploy" / "coolify" / "variables.schema.json"
    app_defaults_path = root / "deploy" / "coolify" / "application.defaults.json"
    defaults_env_path = root / "deploy" / "coolify" / "defaults.env"
    env_example_path = root / ".env.example"
    ref_docs_path = root / "docs" / "reference" / "environment-variables.md"
    docker_dir = root / "docker"

    for required_file in (schema_path, app_defaults_path, defaults_env_path, compose_path, env_example_path, ref_docs_path):
        if not required_file.exists():
            errors.append(f"Arquivo obrigatório ausente: {required_file.relative_to(root)}")
    if errors:
        return errors

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    app_defaults = json.loads(app_defaults_path.read_text(encoding="utf-8"))
    variables: dict[str, dict[str, Any]] = schema.get("variables") or {}
    if not variables:
        return ["deploy/coolify/variables.schema.json não possui seção 'variables' válida."]

    usages, hardcoded_internal = extract_compose_interpolations(compose_path)
    env_example = parse_env_file_vars(env_example_path)
    defaults_env = parse_env_file_vars(defaults_env_path)
    ref_docs_text = ref_docs_path.read_text(encoding="utf-8")
    docker_build_args = parse_dockerfile_build_args(docker_dir)

    # 1. Toda interpolação em compose.coolify.yml deve existir no schema
    for var_name, usage in sorted(usages.items()):
        spec = variables.get(var_name)
        if spec is None:
            errors.append(f"Variável '{var_name}' interpolada em compose.coolify.yml ausente de variables.schema.json.")
            continue
        if usage.required and not spec.get("required", False):
            errors.append(f"Variável '{var_name}' exige ${{...:?}} no Compose, mas schema marca required=false.")
        if usage.defaults and spec.get("default") not in usage.defaults and spec.get("compose_interpolation") == "default":
            expected_defaults = sorted(usage.defaults)
            errors.append(
                f"Padrão divergente para '{var_name}': compose.coolify.yml={expected_defaults}, schema={spec.get('default')!r}."
            )
        if usage.in_build_section and spec.get("secret"):
            errors.append(f"VIOLAÇÃO CRÍTICA: segredo '{var_name}' aparece dentro de seção build: no Compose.")

    # 2. Variáveis secretas independentes sincronizadas com secrets.py
    schema_group = list(schema.get("independent_secret_group") or [])
    if set(schema_group) != set(INDEPENDENT_CREDENTIAL_NAMES):
        errors.append(
            "independent_secret_group em variables.schema.json diverge de open_notebook.security.secrets.INDEPENDENT_CREDENTIAL_NAMES."
        )

    for cred_name in INDEPENDENT_CREDENTIAL_NAMES:
        spec = variables.get(cred_name)
        if not spec:
            errors.append(f"Segredo obrigatório '{cred_name}' ausente de variables.schema.json.")
            continue
        if not spec.get("secret"):
            errors.append(f"Segredo '{cred_name}' deve possuir secret=true.")
        if spec.get("is_buildtime", True):
            errors.append(f"Segredo '{cred_name}' deve possuir is_buildtime=false.")
        if not spec.get("is_runtime", False):
            errors.append(f"Segredo '{cred_name}' deve possuir is_runtime=true.")
        if not spec.get("is_literal", False):
            errors.append(f"Segredo '{cred_name}' deve possuir is_literal=true.")
        if spec.get("is_preview", True):
            errors.append(f"Segredo '{cred_name}' deve possuir is_preview=false.")
        if not spec.get("preserve_existing", False):
            errors.append(f"Segredo '{cred_name}' deve possuir preserve_existing=true.")
        if not spec.get("coolify_managed", False):
            errors.append(f"Segredo '{cred_name}' deve possuir coolify_managed=true.")

    # 3. Nenhum segredo em Dockerfiles ARG ou defaults.env
    for dfile_name, args_set in docker_build_args.items():
        for arg_name in args_set:
            if variables.get(arg_name, {}).get("secret") or arg_name in INDEPENDENT_CREDENTIAL_NAMES:
                errors.append(f"Segredo '{arg_name}' declarado como ARG em docker/{dfile_name}.")

    for key, val in defaults_env.items():
        spec = variables.get(key)
        if not spec:
            errors.append(f"Variável '{key}' em deploy/coolify/defaults.env não declarada no schema.")
            continue
        if spec.get("secret"):
            errors.append(f"Segredo '{key}' não deve possuir valor preenchido em deploy/coolify/defaults.env.")
        expected = str(spec.get("recommended") if "recommended" in spec else (spec.get("default") or ""))
        if val != expected:
            errors.append(f"defaults.env diverge para '{key}': arquivo={val!r}, esperado={expected!r}.")

    # 4. Paridade com .env.example e documentação de referência
    for env_key in env_example:
        if env_key not in variables:
            errors.append(f"Variável '{env_key}' de .env.example ausente em variables.schema.json.")
        if f"`{env_key}`" not in ref_docs_text:
            errors.append(f"Variável '{env_key}' de .env.example ausente em docs/reference/environment-variables.md.")

    # 5. Variáveis coolify_managed=false que estão fixas no Compose
    for var_name, spec in variables.items():
        if spec.get("category") == "internal_fixed" and var_name not in hardcoded_internal:
            errors.append(f"Variável 'internal_fixed' '{var_name}' não encontrada fixa em compose.coolify.yml.")
        if spec.get("secret") and spec.get("is_buildtime"):
            errors.append(f"Variável secreta '{var_name}' marcada incorretamente com is_buildtime=true.")

    # 6. Consistência básica de application.defaults.json e porta web 3010
    compose_raw = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    web_env = compose_raw.get("services", {}).get("bucketows-web", {}).get("environment") or []
    port_ok = any(str(item) == "PORT=${WEB_PORT:-3010}" for item in web_env)
    if not port_ok:
        errors.append("bucketows-web em compose.coolify.yml deve declarar PORT=${WEB_PORT:-3010}.")
    if str(app_defaults.get("internal_port")) != "3010":
        errors.append("deploy/coolify/application.defaults.json deve definir internal_port=3010.")

    return errors

"""Schema declarativo canônico, análise balanceada de Compose e verificação de equivalência."""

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

PRODUCTION_COMPOSE_REL = "deploy/compose.production.yml"
PRODUCTION_CPU_REL = "deploy/compose.production.cpu.yml"
PRODUCTION_NVIDIA_REL = "deploy/compose.production.nvidia.yml"
PRODUCTION_LOCALHOST_REL = "deploy/compose.production.localhost.yml"
COOLIFY_COMPOSE_REL = "deploy/compose.coolify.yml"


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
    path = root / "deploy" / "variables.schema.json"
    return dict(json.loads(path.read_text(encoding="utf-8")))


def load_application_defaults(repo_root: Path | None = None) -> dict[str, Any]:
    root = repo_root or default_repo_root()
    path = root / "deploy" / "coolify" / "application.defaults.json"
    return dict(json.loads(path.read_text(encoding="utf-8")))


def _unescape_double_quoted(inner: str, *, unescape_compose_dollar: bool = True) -> str:
    """Decodifica escapes gerados por format_env_value preservando bytes/caracteres sem perda."""
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if unescape_compose_dollar and ch == "$" and i + 1 < n and inner[i + 1] == "$":
            out.append("$")
            i += 2
            continue
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt in ("\\", '"'):
                out.append(nxt)
                i += 2
                continue
            if nxt == "n":
                out.append("\n")
                i += 2
                continue
            if nxt == "r":
                out.append("\r")
                i += 2
                continue
            if nxt == "t":
                out.append("\t")
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_dotenv_text(
    text: str,
    *,
    unescape_compose_dollar: bool = True,
    reject_duplicates: bool = True,
    reject_invalid: bool = True,
) -> dict[str, str]:
    """Faz parse de conteúdo `.env` com detecção de duplicidades/linhas inválidas e round-trip Docker Compose."""
    values: dict[str, str] = {}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in raw_line:
            if reject_invalid:
                raise ValueError(f"Linha {lineno} inválida no arquivo .env (esperado KEY=VALUE).")
            continue
        key_part, val_part = raw_line.split("=", 1)
        key = key_part.strip()
        if not ENV_NAME_RE.match(key):
            if reject_invalid:
                raise ValueError(f"Linha {lineno} contém nome de variável inválido: {key!r}.")
            continue
        if reject_duplicates and key in values:
            raise ValueError(f"Chave duplicada detectada no arquivo .env (linha {lineno}): {key}.")
        val_clean = val_part.rstrip("\r\n")
        val_ltrim = val_clean.lstrip()
        if val_ltrim.startswith('"') and val_ltrim.rstrip().endswith('"') and len(val_ltrim.rstrip()) >= 2:
            rtrimmed = val_ltrim.rstrip()
            values[key] = _unescape_double_quoted(
                rtrimmed[1:-1],
                unescape_compose_dollar=unescape_compose_dollar,
            )
        elif val_ltrim.startswith("'") and val_ltrim.rstrip().endswith("'") and len(val_ltrim.rstrip()) >= 2:
            rtrimmed = val_ltrim.rstrip()
            values[key] = rtrimmed[1:-1]
        else:
            if val_ltrim.startswith("#"):
                unquoted = ""
            else:
                unquoted = re.split(r"\s+#", val_clean, maxsplit=1)[0].strip()
            if unescape_compose_dollar and "$" in unquoted:
                values[key] = unquoted.replace("$$", "$")
            else:
                values[key] = unquoted
    return values


def parse_coolify_developer_view_text(text: str) -> dict[str, str]:
    """Faz parse específico de bloco Coolify Developer View validando diretivas `# coolify:` e duplicidades."""
    values: dict[str, str] = {}
    pending_directive = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("# coolify:"):
            pending_directive = True
            continue
        if not stripped or stripped.startswith("#"):
            if pending_directive:
                raise ValueError(f"Diretiva '# coolify:' na linha {lineno} deve preceder imediatamente KEY=VALUE.")
            continue
        if "=" not in line:
            raise ValueError(f"Linha {lineno} inválida no bloco Coolify Developer View (esperado KEY=VALUE).")
        pending_directive = False
        parsed = parse_dotenv_text(line, unescape_compose_dollar=False, reject_duplicates=True, reject_invalid=True)
        for k, v in parsed.items():
            if k in values:
                raise ValueError(f"Chave duplicada no bloco Coolify Developer View (linha {lineno}): {k}.")
            values[k] = v
    if pending_directive:
        raise ValueError("Diretiva '# coolify:' no fim do arquivo sem atribuição KEY=VALUE.")
    return values


def parse_env_file_vars(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    if any(line.strip().startswith("# coolify:") for line in text.splitlines()):
        return parse_coolify_developer_view_text(text)
    return parse_dotenv_text(text)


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
    """Valida sincronização canônica entre variables.schema.json, arquivos Compose de produção, .env.example e Dockerfiles."""
    root = repo_root or default_repo_root()
    errors: list[str] = []

    prod_path = root / PRODUCTION_COMPOSE_REL
    cpu_path = root / PRODUCTION_CPU_REL
    nvidia_path = root / PRODUCTION_NVIDIA_REL
    localhost_path = root / PRODUCTION_LOCALHOST_REL
    coolify_path = root / COOLIFY_COMPOSE_REL
    schema_path = root / "deploy" / "variables.schema.json"
    app_defaults_path = root / "deploy" / "coolify" / "application.defaults.json"
    defaults_env_path = root / "deploy" / "defaults.env"
    env_example_path = root / ".env.example"
    ref_docs_path = root / "docs" / "reference" / "environment-variables.md"
    docker_dir = root / "docker"

    for required_file in (
        schema_path,
        app_defaults_path,
        defaults_env_path,
        prod_path,
        cpu_path,
        nvidia_path,
        coolify_path,
        env_example_path,
        ref_docs_path,
    ):
        if not required_file.exists():
            errors.append(f"Arquivo obrigatório ausente: {required_file.relative_to(root)}")
    if errors:
        return errors

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    app_defaults = json.loads(app_defaults_path.read_text(encoding="utf-8"))
    variables: dict[str, dict[str, Any]] = schema.get("variables") or {}
    if not variables:
        return ["deploy/variables.schema.json não possui seção 'variables' válida."]

    usages, hardcoded_internal = extract_compose_interpolations(prod_path)
    for override_file in (cpu_path, nvidia_path, localhost_path, coolify_path):
        if not override_file.exists():
            continue
        ov_usages, _ = extract_compose_interpolations(override_file)
        for vname, ov_u in ov_usages.items():
            if vname not in usages:
                usages[vname] = ov_u
            else:
                usages[vname].in_build_section = usages[vname].in_build_section or ov_u.in_build_section
                usages[vname].required = usages[vname].required or ov_u.required

    env_example = parse_env_file_vars(env_example_path)
    defaults_env = parse_env_file_vars(defaults_env_path)
    ref_docs_text = ref_docs_path.read_text(encoding="utf-8")
    docker_build_args = parse_dockerfile_build_args(docker_dir)

    for var_name, usage in sorted(usages.items()):
        spec = variables.get(var_name)
        if spec is None:
            errors.append(f"Variável '{var_name}' interpolada no Compose de produção ausente de deploy/variables.schema.json.")
            continue
        if usage.required and not spec.get("required", False):
            errors.append(f"Variável '{var_name}' exige ${{...:?}} no Compose, mas schema marca required=false.")
        if usage.defaults and spec.get("default") not in usage.defaults and spec.get("compose_interpolation") == "default":
            if var_name != "OLLAMA_FLASH_ATTENTION":  # 0 em CPU base, 1 em NVIDIA override
                expected_defaults = sorted(usage.defaults)
                errors.append(
                    f"Padrão divergente para '{var_name}': Compose={expected_defaults}, schema={spec.get('default')!r}."
                )
        if usage.in_build_section and spec.get("secret"):
            errors.append(f"VIOLAÇÃO CRÍTICA: segredo '{var_name}' aparece dentro de seção build: no Compose.")

    schema_group = list(schema.get("independent_secret_group") or [])
    if set(schema_group) != set(INDEPENDENT_CREDENTIAL_NAMES):
        errors.append(
            "independent_secret_group em deploy/variables.schema.json diverge de open_notebook.security.secrets.INDEPENDENT_CREDENTIAL_NAMES."
        )

    for cred_name in INDEPENDENT_CREDENTIAL_NAMES:
        spec = variables.get(cred_name)
        if not spec:
            errors.append(f"Segredo obrigatório '{cred_name}' ausente de deploy/variables.schema.json.")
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

    for dfile_name, args_set in docker_build_args.items():
        for arg_name in args_set:
            if variables.get(arg_name, {}).get("secret") or arg_name in INDEPENDENT_CREDENTIAL_NAMES:
                errors.append(f"Segredo '{arg_name}' declarado como ARG em docker/{dfile_name}.")

    for key, val in defaults_env.items():
        spec = variables.get(key)
        if not spec:
            errors.append(f"Variável '{key}' em deploy/defaults.env não declarada no schema.")
            continue
        if spec.get("secret"):
            errors.append(f"Segredo '{key}' não deve possuir valor preenchido em deploy/defaults.env.")
        expected = str(spec.get("recommended") if "recommended" in spec else (spec.get("default") or ""))
        if val != expected:
            errors.append(f"deploy/defaults.env diverge para '{key}': arquivo={val!r}, esperado={expected!r}.")

    for env_key in env_example:
        if env_key not in variables:
            errors.append(f"Variável '{env_key}' de .env.example ausente em deploy/variables.schema.json.")
        if f"`{env_key}`" not in ref_docs_text:
            errors.append(f"Variável '{env_key}' de .env.example ausente em docs/reference/environment-variables.md.")

    for var_name, spec in variables.items():
        if spec.get("category") == "internal_fixed" and var_name not in hardcoded_internal:
            errors.append(f"Variável 'internal_fixed' '{var_name}' não encontrada fixa em compose.production.yml.")
        if spec.get("secret") and spec.get("is_buildtime"):
            errors.append(f"Variável secreta '{var_name}' marcada incorretamente com is_buildtime=true.")

    compose_raw = yaml.safe_load(prod_path.read_text(encoding="utf-8"))
    web_env = compose_raw.get("services", {}).get("bucketows-web", {}).get("environment") or []
    if not any(str(item) == "PORT=${WEB_PORT:-3010}" for item in web_env):
        errors.append("bucketows-web em deploy/compose.production.yml deve declarar PORT=${WEB_PORT:-3010}.")
    if str(app_defaults.get("internal_port")) != "3010":
        errors.append("deploy/coolify/application.defaults.json deve definir internal_port=3010.")

    return errors

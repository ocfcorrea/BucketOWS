"""Núcleo criptográfico independente de plataforma para geração e preservação dos 11 segredos."""

from __future__ import annotations

import os
from typing import Any

from open_notebook.security.secrets import (
    INDEPENDENT_CREDENTIAL_NAMES,
    INSECURE_PLACEHOLDERS,
)

SECRET_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "SURREAL_ROOT_PASSWORD": (
        "Administração inicial do SurrealDB (bootstrap)",
        "Impede manutenção/rebootstrap administrativo caso o usuário root precise autenticar; não expõe arquivos cifrados.",
    ),
    "SURREAL_MIGRATION_PASSWORD": (
        "Execução controlada de migrations (DB:OWNER)",
        "Bloqueia futuras migrations até redefinir a senha via root no SurrealDB.",
    ),
    "SURREAL_PASSWORD": (
        "Runtime da API e workers (DB:EDITOR)",
        "API, worker e transcriber falham ao conectar ao banco até realinhar a senha no SurrealDB.",
    ),
    "SURREAL_BACKUP_PASSWORD": (
        "Exportação somente leitura no backup (ROOT:VIEWER)",
        "Impede novas exportações surreal export no bucketows-backup até realinhar o usuário no banco.",
    ),
    "APP_SECRET": (
        "Segredo mestre interno da aplicação",
        "Pode invalidar tokens/assinaturas derivadas da aplicação.",
    ),
    "SESSION_SECRET": (
        "Assinatura e derivação de sessões e tokens CSRF",
        "Invalida todas as sessões ativas, exigindo novo login dos usuários.",
    ),
    "OPEN_NOTEBOOK_ENCRYPTION_KEY": (
        "Criptografia AES-256-GCM de credenciais/dados sensíveis em repouso",
        "PERDA CRÍTICA: registros cifrados com esta chave ficam ilegíveis sem rotação controlada (OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS).",
    ),
    "BOOTSTRAP_TOKEN": (
        "Criação única do primeiro Superadministrador em /login",
        "Impede conclusão do bootstrap web inicial antes da criação do primeiro admin; sem efeito após concluído.",
    ),
    "EGRESS_SHARED_TOKEN": (
        "Autenticação interna entre bucketows-api e bucketows-egress",
        "Bloqueia comunicação entre API e gateway de saída se divergir entre os containers.",
    ),
    "BACKUP_COORD_TOKEN": (
        "Coordenação da trava exclusiva backup_lock entre API e backup",
        "Impede aquisição de quiesce consistente no backup automatizado.",
    ),
    "RESTIC_PASSWORD": (
        "Criptografia do repositório Restic",
        "PERDA CRÍTICA IRREVERSÍVEL: impede abrir ou restaurar todos os snapshots Restic criptografados com esta senha.",
    ),
}


class ExistingSecretMissingError(RuntimeError):
    """Levantado quando recuperação/atualização encontra segredo existente ausente sem preservação."""


def generate_independent_secret(existing_values: set[str] | None = None) -> str:
    """Gera segredo criptograficamente seguro (64 chars hex / 256 bits) único no conjunto."""
    seen = existing_values if existing_values is not None else set()
    for _ in range(32):
        # os.urandom evita o conflito com o módulo stdlib `secrets` quando este arquivo
        # (`scripts/setup/secrets.py`) tem seu diretório adicionado ao sys.path.
        candidate = os.urandom(32).hex()
        if candidate not in seen and candidate.lower() not in INSECURE_PLACEHOLDERS:
            seen.add(candidate)
            return candidate
    raise RuntimeError("Falha ao gerar segredo independente único após 32 tentativas.")


def generate_all_independent_secrets(
    existing_map: dict[str, str] | None = None,
    *,
    preserve_existing: bool = True,
) -> tuple[dict[str, str], list[str], list[str]]:
    """Gera os 11 segredos independentes preservando entradas válidas existentes quando autorizado."""
    existing = dict(existing_map or {})
    used_values: set[str] = {
        v.strip() for k, v in existing.items() if k in INDEPENDENT_CREDENTIAL_NAMES and v and v.strip()
    }
    result: dict[str, str] = {}
    generated: list[str] = []
    preserved: list[str] = []

    for name in INDEPENDENT_CREDENTIAL_NAMES:
        raw_cur = existing.get(name, "")
        if preserve_existing and raw_cur != "":
            if raw_cur != raw_cur.strip():
                raise ValueError(
                    f"Segredo '{name}' contém espaços em branco nas extremidades; rejeitado para evitar modificação silenciosa."
                )
            result[name] = raw_cur
            preserved.append(name)
        else:
            result[name] = generate_independent_secret(used_values)
            generated.append(name)
    return result, generated, preserved


def validate_independent_secrets_map(
    values: dict[str, str],
    *,
    locked_keys: set[str] | None = None,
    min_length: int = 16,
) -> list[str]:
    """Verifica presença, formato mínimo e unicidade mútua dos 11 segredos."""
    errors: list[str] = []
    locked = locked_keys or set()
    seen: dict[str, str] = {}

    for name in INDEPENDENT_CREDENTIAL_NAMES:
        raw = values.get(name, "")
        if not raw or not raw.strip():
            if name not in locked:
                errors.append(f"Segredo obrigatório '{name}' ausente.")
            continue
        if "\n" in raw or "\r" in raw:
            errors.append(f"{name}: valor multiline não permitido para segredo single-line.")
        cleaned = raw.strip()
        if cleaned.lower() in INSECURE_PLACEHOLDERS:
            errors.append(f"{name}: placeholder inseguro rejeitado.")
        if len(cleaned) < min_length:
            errors.append(f"{name}: exige ao menos {min_length} caracteres (atual={len(cleaned)}).")
        if cleaned in seen:
            other = seen[cleaned]
            errors.append(f"Segredo '{name}' reutiliza exatamente o mesmo valor de '{other}'.")
        else:
            seen[cleaned] = name
    return errors


def mask_secret_value(name: str, value: str | None, schema: dict[str, Any]) -> str:
    """Mascara valores confidenciais sem vazar segredos em logs ou relatórios."""
    spec = (schema.get("variables") or {}).get(name, {})
    is_secret = bool(spec.get("secret")) or name in INDEPENDENT_CREDENTIAL_NAMES
    if value is None or value == "":
        return "<vazio>"
    if is_secret:
        return f"<oculto:{len(value)} chars>"
    return value


def manual_generation_snippet() -> str:
    """Retorna procedimento manual seguro (sem duplicar chaves, modo 0600 pré-escrita e sem eco em stdout)."""
    keys_space = " ".join(INDEPENDENT_CREDENTIAL_NAMES)
    keys_regex = "|".join(INDEPENDENT_CREDENTIAL_NAMES)
    return "\n".join(
        [
            "# Procedimento manual seguro (não sobrescreve instalação existente, cria modo 0600 antes de gravar, sem duplicatas e sem imprimir segredos):",
            "set -euo pipefail",
            "mkdir -p deploy/private",
            'TARGET_ENV="deploy/private/.env"',
            'test ! -e "$TARGET_ENV" || { echo "ERRO: $TARGET_ENV já existe; não sobrescrever." >&2; exit 1; }',
            'TMP_ENV="$(mktemp deploy/private/.env.tmp.XXXXXX)"',
            'trap \'rm -f "$TMP_ENV"\' EXIT',
            'chmod 600 "$TMP_ENV"',
            f'grep -Ev \'^({keys_regex})=\' .env.example > "$TMP_ENV"',
            f"for var in {keys_space}; do",
            '  val="$(openssl rand -hex 32)"',
            '  test -n "$val" || { echo "ERRO: falha ao gerar segredo para $var." >&2; exit 1; }',
            '  printf \'%s=%s\\n\' "$var" "$val" >> "$TMP_ENV"',
            "done",
            'echo "# Preencha APP_BASE_URL, STORAGE_HOST_ROOT e EXPECTED_STORAGE_ID em $TARGET_ENV antes do compose up."',
            'mv -n "$TMP_ENV" "$TARGET_ENV"',
            "trap - EXIT",
            'echo "[OK] $TARGET_ENV criado com modo 0600 (11 segredos independentes sem duplicação)."',
            "",
            "# Alternativa Python 3 pura (substituindo o bloco openssl caso openssl não esteja instalado):",
            "# python3 -c 'import secrets; keys="
            + repr(list(INDEPENDENT_CREDENTIAL_NAMES))
            + "; print(\"\\n\".join(f\"{k}={secrets.token_hex(32)}\" for k in keys))' >> \"$TMP_ENV\"",
        ]
    )

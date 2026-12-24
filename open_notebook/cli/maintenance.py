"""CLI de manutenção operacional (P0.4): estado, manutenção, downgrade guardado e roll-forward.

Uso típico (runbook em docs/RUNBOOK-UPDATE.md):
  uv run python -m open_notebook.cli.maintenance status
  uv run python -m open_notebook.cli.maintenance enter --reason "atualizacao"
  uv run python -m open_notebook.cli.maintenance leave
  uv run python -m open_notebook.cli.maintenance downgrade --from 38 --to 37
  uv run python -m open_notebook.cli.maintenance roll-forward
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
from typing import Any, NoReturn, Optional, Sequence, Set, Tuple

from open_notebook.auth.rbac import PolicyDecisionPoint
from open_notebook.auth.service import AuthenticationFailure, AuthService
from open_notebook.database.async_migrate import AsyncMigration, AsyncMigrationManager
from open_notebook.database.maintenance import (
    DowngradeBlockedError,
    MaintenanceError,
    enter_full_maintenance,
    leave_maintenance,
    perform_guarded_schema_downgrade,
    read_system_state,
    reconcile_restored_intents,
)
from open_notebook.database.state_store import build_backend_from_env
from open_notebook.processing.queue import ProcessingQueue
from open_notebook.security.audit import AuditLogger
from open_notebook.security.crypto import KeyRing, SecretCipher


def _backend():
    backend = build_backend_from_env(require_for_prod=True)
    if backend is None:
        raise RuntimeError("SURREAL_URL obrigatório para operações de manutenção.")
    return backend


def _build_operator_auth(backend) -> AuthService:
    from open_notebook.security.secrets import get_secret_provider

    provider = get_secret_provider()
    enc_key = provider.get_secret("OPEN_NOTEBOOK_ENCRYPTION_KEY") or ""
    session_secret = provider.get_secret("SESSION_SECRET") or ""
    if not enc_key or not session_secret:
        raise RuntimeError(
            "OPEN_NOTEBOOK_ENCRYPTION_KEY e SESSION_SECRET obrigatórios para autenticar o "
            "operador (via provedor de segredos do runtime: ambiente, arquivo *_FILE ou OpenBao)."
        )
    cipher = SecretCipher(
        KeyRing.from_secret_provider(
            active_secret=enc_key,
            provider=provider,
        )
    )
    pdp = PolicyDecisionPoint(backend=backend)
    audit = AuditLogger(backend=backend)
    return AuthService(
        pdp=pdp,
        audit=audit,
        cipher=cipher,
        session_pepper=session_secret,
        backend=backend,
    )


_LEGACY_TOKEN_FLAGS = ("--api-token", "--session-token")


class _NoEchoArgumentParser(argparse.ArgumentParser):
    """Parser que desabilita abreviações e nunca ecoa argumentos em erros."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        print(
            json.dumps(
                {
                    "error": (
                        "Argumentos inválidos; use --api-token-stdin, "
                        "--session-token-stdin, variáveis BUCKETOWS_OPERATOR_* "
                        "em canal protegido ou autenticação por senha."
                    )
                },
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        self.exit(2)


def _contains_legacy_token_flag(argv: Sequence[str]) -> bool:
    return any(arg.split("=", 1)[0] in _LEGACY_TOKEN_FLAGS for arg in argv)


def _stdin_is_tty() -> bool:
    isatty = getattr(sys.stdin, "isatty", None)
    return bool(isatty()) if callable(isatty) else False


def _read_token_from_stdin(prompt: str) -> str:
    """Lê token do stdin; em terminal interativo usa prompt sem eco."""
    if _stdin_is_tty():
        raw = getpass.getpass(prompt)
    else:
        raw = sys.stdin.readline()
    return raw.rstrip("\r\n").strip()


def _reject_legacy_token_arguments(args: argparse.Namespace) -> None:
    if getattr(args, "api_token", None) is not None or getattr(
        args, "session_token", None
    ) is not None:
        raise PermissionError(
            "As opções --api-token e --session-token foram removidas para evitar "
            "exposição de credenciais em argumentos; use --api-token-stdin, "
            "--session-token-stdin, variáveis BUCKETOWS_OPERATOR_* em canal protegido "
            "ou autenticação por senha."
        )


def _authenticate_cli_operator(
    backend, args: argparse.Namespace
) -> Tuple[AuthService, str, Optional[Set[str]], Optional[Tuple[str, str]]]:
    """Autentica criptograficamente o operador do recover-restored-upload.

    Precedência inequívoca: uma única modalidade explícita entre
    --api-token-stdin, --session-token-stdin ou senha vence variáveis de ambiente
    herdadas. Sem modalidade explícita, aceita apenas uma modalidade do ambiente
    (BUCKETOWS_OPERATOR_API_TOKEN, BUCKETOWS_OPERATOR_SESSION_TOKEN ou
    BUCKETOWS_OPERATOR_PASSWORD); combinações ambíguas são recusadas. Tokens são
    lidos apenas do stdin (prompt sem eco em terminal interativo) ou do ambiente,
    nunca de argumentos da linha de comando; as antigas opções --api-token e
    --session-token são recusadas. Recusa qualquer tentativa de autodeclaração
    por ``--actor-id`` sem credencial ou em desacordo com o token/sessão/usuário
    autenticado; nunca registra tokens/senhas.
    """
    _reject_legacy_token_arguments(args)
    auth = _build_operator_auth(backend)
    claimed_actor = str(getattr(args, "actor_id", None) or "").strip()
    api_token_stdin = bool(getattr(args, "api_token_stdin", False))
    session_token_stdin = bool(getattr(args, "session_token_stdin", False))
    explicit_username = str(getattr(args, "username", None) or "").strip()
    password_stdin_flag = bool(getattr(args, "password_stdin", False))
    totp_code = str(getattr(args, "totp_code", None) or "").strip() or None
    explicit_password = bool(
        explicit_username or password_stdin_flag or totp_code is not None
    )
    explicit_methods: list[str] = []
    if api_token_stdin:
        explicit_methods.append("--api-token-stdin")
    if session_token_stdin:
        explicit_methods.append("--session-token-stdin")
    if explicit_password:
        explicit_methods.append("--username/--password-stdin/--totp-code")
    if len(explicit_methods) > 1:
        raise PermissionError(
            "Combinação ambígua de credenciais explícitas ("
            + ", ".join(explicit_methods)
            + "); informe apenas uma modalidade de autenticação."
        )

    method = ""
    api_token = ""
    session_token = ""
    if api_token_stdin:
        method = "api"
        api_token = _read_token_from_stdin(
            "Token de API do operador (entrada sem eco): "
        )
        if not api_token:
            raise PermissionError(
                "Token de API vazio no stdin; informe-o por canal protegido."
            )
    elif session_token_stdin:
        method = "session"
        session_token = _read_token_from_stdin(
            "Token de sessão do operador (entrada sem eco): "
        )
        if not session_token:
            raise PermissionError(
                "Token de sessão vazio no stdin; informe-o por canal protegido."
            )
    elif explicit_password:
        method = "password"
    else:
        env_api = str(os.environ.get("BUCKETOWS_OPERATOR_API_TOKEN") or "").strip()
        env_session = str(
            os.environ.get("BUCKETOWS_OPERATOR_SESSION_TOKEN") or ""
        ).strip()
        env_password = str(os.environ.get("BUCKETOWS_OPERATOR_PASSWORD") or "")
        env_methods: list[str] = []
        if env_api:
            env_methods.append("BUCKETOWS_OPERATOR_API_TOKEN")
        if env_session:
            env_methods.append("BUCKETOWS_OPERATOR_SESSION_TOKEN")
        if env_password:
            env_methods.append("BUCKETOWS_OPERATOR_PASSWORD")
        if len(env_methods) > 1:
            raise PermissionError(
                "Combinação ambígua de credenciais no ambiente ("
                + ", ".join(env_methods)
                + "); defina apenas uma modalidade ou selecione explicitamente via flag."
            )
        if env_api:
            method, api_token = "api", env_api
        elif env_session:
            method, session_token = "session", env_session
        else:
            method = "password"

    if method == "api":
        svc, tok = auth.authenticate_api_token(api_token)
        if claimed_actor and claimed_actor != svc.id:
            raise PermissionError(
                "Impersonação recusada: --actor-id diverge da conta de serviço autenticada."
            )
        return auth, svc.id, set(svc.scopes) & set(tok.scopes), None

    if method == "session":
        user, _sess = auth.authenticate_session(session_token)
        if claimed_actor and claimed_actor != user.id:
            raise PermissionError(
                "Impersonação recusada: --actor-id diverge do usuário autenticado na sessão."
            )
        return auth, user.id, None, None

    password = ""
    if password_stdin_flag:
        password = sys.stdin.readline().rstrip("\r\n")
    elif os.environ.get("BUCKETOWS_OPERATOR_PASSWORD"):
        password = str(os.environ.get("BUCKETOWS_OPERATOR_PASSWORD") or "")
    elif sys.stdin.isatty():
        password = getpass.getpass("Senha do operador autorizado: ")

    if not password:
        raise PermissionError(
            "Autenticação obrigatória do operador via --session-token-stdin, "
            "--api-token-stdin, variáveis BUCKETOWS_OPERATOR_* em canal protegido ou "
            "senha (--username + --password-stdin / BUCKETOWS_OPERATOR_PASSWORD)."
        )

    username = explicit_username
    if not username:
        if claimed_actor:
            user_row = backend.get_by_id(claimed_actor, table="user")
            username = str((user_row or {}).get("username") or "").strip()
        if not username:
            raise PermissionError(
                "--username (ou --actor-id de usuário ativo existente) obrigatório para autenticar por senha."
            )

    user, _raw, temp_session = auth.login_local(
        username=username,
        password=password,
        source_ip="127.0.0.1",
        user_agent="bucketows-maintenance-cli",
        totp_code=totp_code,
    )
    if claimed_actor and claimed_actor != user.id:
        auth.revoke_session_by_id(user.id, temp_session.id, actor_id=user.id)
        raise PermissionError(
            "Impersonação recusada: --actor-id diverge da credencial autenticada."
        )
    return auth, user.id, None, (user.id, temp_session.id)


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if _contains_legacy_token_flag(raw_argv):
        print(
            json.dumps(
                {
                    "error": (
                        "As opções --api-token e --session-token foram removidas "
                        "para evitar exposição de credenciais em argumentos; use "
                        "--api-token-stdin, --session-token-stdin, variáveis "
                        "BUCKETOWS_OPERATOR_* em canal protegido ou autenticação "
                        "por senha."
                    )
                },
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 2
    parser = _NoEchoArgumentParser(
        prog="bucketows-maintenance",
        description="Coordenação de manutenção, downgrade guardado e roll-forward do BucketOWS.",
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Exibe versão do schema e estado operacional persistido.")

    p_enter = sub.add_parser("enter", help="Entra em manutenção (draining + drenagem da outbox).")
    p_enter.add_argument("--reason", default="maintenance")
    p_enter.add_argument("--timeout", type=float, default=60.0)

    sub.add_parser("leave", help="Sai da manutenção (volta ao estado normal).")

    p_down = sub.add_parser("downgrade", help="Downgrade guardado 38 -> 37.")
    p_down.add_argument("--from", dest="from_version", type=int, default=38)
    p_down.add_argument("--to", dest="to_version", type=int, default=37)
    p_down.add_argument("--timeout", type=float, default=60.0)

    sub.add_parser(
        "roll-forward",
        help="Reaplica a migration pendente ou repara/reverifica o schema e limpa recovery_required.",
    )

    p_resume_upload = sub.add_parser(
        "resume-upload",
        aliases=["reconcile-upload"],
        help=(
            "Retoma a admissão de upload persistido sem reupload, validando documento, "
            "versão, arquivo e reutilizando a chave de idempotência original."
        ),
    )
    p_resume_upload.add_argument(
        "--document-id",
        required=True,
        help="ID do documento preservado (ex.: document:uuid).",
    )
    p_resume_upload.add_argument(
        "--version-id",
        default=None,
        help="ID da versão atual do documento (opcional; padrão: current_version_id).",
    )

    p_reconcile = sub.add_parser(
        "reconcile-restored",
        help=(
            "Lista (sem IDs) ou reconcilia explicitamente jobs/outbox de restore_epoch "
            "anterior para o epoch atual (exige estado normal)."
        ),
    )
    p_reconcile.add_argument(
        "--jobs",
        default="",
        help="IDs de processing_job separados por vírgula (ex.: processing_job:abc,processing_job:def).",
    )
    p_reconcile.add_argument(
        "--outbox",
        default="",
        help="IDs de audit_outbox separados por vírgula (ex.: audit_outbox:abc).",
    )
    p_reconcile.add_argument(
        "--expected-epoch",
        type=int,
        default=None,
        help="restore_epoch exibido pela listagem inspecionada (obrigatório ao reconciliar IDs).",
    )
    p_reconcile.add_argument(
        "--expected-operation-revision",
        type=int,
        default=None,
        help="operation_revision exibido pela listagem inspecionada (obrigatório ao reconciliar IDs).",
    )
    p_reconcile.add_argument("--reason", default="reconcile_restored_intents")
    p_reconcile.add_argument("--actor-id", default="system:maintenance")

    p_recover_upload = sub.add_parser(
        "recover-restored-upload",
        help=(
            "Recupera de forma autorizada e auditável upload da versão atual cujo job "
            "histórico (restore_epoch anterior) está em error com tentativas esgotadas."
        ),
    )
    p_recover_upload.add_argument(
        "--document-id",
        required=True,
        help="ID do documento preservado (ex.: document:uuid).",
    )
    p_recover_upload.add_argument(
        "--library-id",
        required=True,
        help="ID da biblioteca proprietária do documento (obrigatório para isolamento).",
    )
    p_recover_upload.add_argument(
        "--version-id",
        default=None,
        help="ID da versão atual do documento (opcional; padrão: current_version_id).",
    )
    p_recover_upload.add_argument(
        "--expected-epoch",
        type=int,
        required=True,
        help="restore_epoch atual confirmado antes da recuperação.",
    )
    p_recover_upload.add_argument(
        "--expected-operation-revision",
        type=int,
        required=True,
        help="operation_revision atual confirmado antes da recuperação.",
    )
    p_recover_upload.add_argument(
        "--actor-id",
        default=None,
        help="Opcional; quando informado deve coincidir exatamente com a identidade autenticada.",
    )
    p_recover_upload.add_argument(
        "--username",
        default=None,
        help="Nome de usuário do operador para autenticação por senha.",
    )
    p_recover_upload.add_argument(
        "--password-stdin",
        action="store_true",
        help="Lê a senha do operador via stdin; forneça por canal protegido.",
    )
    p_recover_upload.add_argument(
        "--totp-code",
        default=None,
        help="Código MFA TOTP quando habilitado na conta do operador.",
    )
    p_recover_upload.add_argument(
        "--session-token-stdin",
        action="store_true",
        help=(
            "Lê o token de sessão ativo do operador via stdin (prompt sem eco em "
            "terminal interativo); use canal protegido ou "
            "BUCKETOWS_OPERATOR_SESSION_TOKEN."
        ),
    )
    p_recover_upload.add_argument(
        "--api-token-stdin",
        action="store_true",
        help=(
            "Lê o token de API btk_... via stdin (prompt sem eco em terminal "
            "interativo), com escopo documents.reprocess na biblioteca; use canal "
            "protegido ou BUCKETOWS_OPERATOR_API_TOKEN."
        ),
    )
    p_recover_upload.add_argument(
        "--reason",
        default="recover_restored_exhausted_upload",
        help="Motivo operacional registrado na trilha de auditoria.",
    )

    args = parser.parse_args(raw_argv)
    backend = _backend()
    try:
        if args.command == "status":
            print(json.dumps(read_system_state(backend), indent=2, default=str, ensure_ascii=False))
            return 0
        if args.command == "enter":
            state = enter_full_maintenance(
                backend, reason=args.reason, timeout_seconds=args.timeout
            )
            print(json.dumps({"maintenance_state": state["maintenance_state"]}, ensure_ascii=False))
            return 0
        if args.command == "leave":
            state = leave_maintenance(backend)
            print(json.dumps({"maintenance_state": state["maintenance_state"]}, ensure_ascii=False))
            return 0
        if args.command == "downgrade":
            down = AsyncMigration.from_file(
                f"open_notebook/database/migrations/{args.from_version}_down.surrealql"
            )
            result = perform_guarded_schema_downgrade(
                backend,
                current_version=args.from_version,
                target_version=args.to_version,
                down_sql=down.sql,
                timeout_seconds=args.timeout,
            )
            print(json.dumps(result, default=str, ensure_ascii=False))
            return 0
        if args.command == "roll-forward":
            asyncio.run(AsyncMigrationManager().run_migration_up())
            state = read_system_state(backend)
            print(
                json.dumps(
                    {
                        "schema_version": state["schema_version"],
                        "maintenance_state": state["maintenance_state"],
                        "migration_state": state["migration_state"],
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        if args.command in ("resume-upload", "reconcile-upload"):
            result = ProcessingQueue(backend=backend).resume_upload_document(
                document_id=args.document_id,
                version_id=args.version_id,
            )
            print(json.dumps(result, indent=2, default=str, ensure_ascii=False))
            return 0
        if args.command == "reconcile-restored":
            job_ids = [item.strip() for item in args.jobs.split(",") if item.strip()]
            outbox_ids = [item.strip() for item in args.outbox.split(",") if item.strip()]
            if (job_ids or outbox_ids) and (
                args.expected_epoch is None or args.expected_operation_revision is None
            ):
                raise RuntimeError(
                    "Reconciliação explícita exige --expected-epoch e "
                    "--expected-operation-revision exibidos pela listagem inspecionada."
                )
            result = reconcile_restored_intents(
                backend,
                job_ids=job_ids,
                outbox_ids=outbox_ids,
                reason=args.reason,
                actor_id=args.actor_id,
                expected_restore_epoch=args.expected_epoch,
                expected_operation_revision=args.expected_operation_revision,
            )
            print(json.dumps(result, indent=2, default=str, ensure_ascii=False))
            return 0
        if args.command == "recover-restored-upload":
            auth, verified_actor_id, token_scopes, temp_sess = _authenticate_cli_operator(
                backend, args
            )
            try:
                result = ProcessingQueue(backend=backend).recover_restored_exhausted_upload(
                    document_id=args.document_id,
                    library_id=args.library_id,
                    version_id=args.version_id,
                    expected_restore_epoch=args.expected_epoch,
                    expected_operation_revision=args.expected_operation_revision,
                    actor_id=verified_actor_id,
                    reason=args.reason,
                    pdp=auth.pdp,
                    token_scopes=token_scopes,
                )
            finally:
                if temp_sess is not None:
                    auth.revoke_session_by_id(
                        temp_sess[0], temp_sess[1], actor_id=temp_sess[0]
                    )
            print(json.dumps(result, indent=2, default=str, ensure_ascii=False))
            return 0
    except (
        MaintenanceError,
        DowngradeBlockedError,
        AuthenticationFailure,
        PermissionError,
        RuntimeError,
        ValueError,
    ) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    finally:
        backend.reset_connection()
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

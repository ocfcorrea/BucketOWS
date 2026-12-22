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
import json
import sys
from typing import Optional, Sequence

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


def _backend():
    backend = build_backend_from_env(require_for_prod=True)
    if backend is None:
        raise RuntimeError("SURREAL_URL obrigatório para operações de manutenção.")
    return backend


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bucketows-maintenance",
        description="Coordenação de manutenção, downgrade guardado e roll-forward do BucketOWS.",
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
        required=True,
        help="Identificador do ator autorizado (validado via PDP RBAC).",
    )
    p_recover_upload.add_argument(
        "--reason",
        default="recover_restored_exhausted_upload",
        help="Motivo operacional registrado na trilha de auditoria.",
    )

    args = parser.parse_args(argv)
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
            result = ProcessingQueue(backend=backend).recover_restored_exhausted_upload(
                document_id=args.document_id,
                library_id=args.library_id,
                version_id=args.version_id,
                expected_restore_epoch=args.expected_epoch,
                expected_operation_revision=args.expected_operation_revision,
                actor_id=args.actor_id,
                reason=args.reason,
            )
            print(json.dumps(result, indent=2, default=str, ensure_ascii=False))
            return 0
    except (MaintenanceError, DowngradeBlockedError, PermissionError, RuntimeError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    finally:
        backend.reset_connection()
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

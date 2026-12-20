"""Testes de controles do Release Gate 02 (Compose estrito, credenciais independentes e concorrência)."""

from __future__ import annotations

import pathlib
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import CSRF_COOKIE_NAME, SESSION_COOKIE_NAME, BucketOWSRuntime
from open_notebook.auth.models import (
    RoleAssignment,
    ScopeType,
    UserStatus,
)
from open_notebook.security.egress import DataClassification
from open_notebook.security.secrets import (
    EnvironmentSecretProvider,
    SecretConfigurationError,
    validate_independent_credentials,
    validate_startup_secrets,
)
from open_notebook.vault.library import LibraryKind
from scripts.validate_compose import parse_strict_yaml, validate_coolify_compose


def test_release_001_compose_strict_yaml_rejects_duplicates_and_validates_coolify(tmp_path: pathlib.Path) -> None:
    bad = tmp_path / "dup.yml"
    bad.write_text("services:\n  api:\n    image: a\n  api:\n    image: b\n", encoding="utf-8")
    with pytest.raises(Exception, match="chave YAML duplicada"):
        parse_strict_yaml(bad)

    root = pathlib.Path(__file__).resolve().parent.parent.parent
    coolify = root / "deploy" / "compose.coolify.yml"
    errors = validate_coolify_compose(coolify)
    assert errors == [], f"Erros em compose.coolify.yml: {errors}"

    for cfile in (root / "deploy").glob("compose*.yml"):
        parse_strict_yaml(cfile)


def test_release_009_independent_credentials_reject_reuse_and_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    base_env = {
        "APP_ENV": "production",
        "SURREAL_ROOT_PASSWORD": "root-pass-unico-0123456789",
        "SURREAL_PASSWORD": "app-pass-unico-0123456789",
        "SURREAL_MIGRATION_PASSWORD": "mig-pass-unico-0123456789",
        "SURREAL_BACKUP_PASSWORD": "bkp-pass-unico-0123456789",
        "APP_SECRET": "app-sec-unico-0123456789abcdef",
        "SESSION_SECRET": "ses-sec-unico-0123456789abcdef",
        "OPEN_NOTEBOOK_ENCRYPTION_KEY": "enc-key-unico-0123456789abcdef",
        "BOOTSTRAP_TOKEN": "boot-tok-unico-0123456789abcdef",
        "RESTIC_PASSWORD": "restic-unico-0123456789abcdef",
        "EGRESS_SHARED_TOKEN": "egress-unico-0123456789abcdef",
        "BACKUP_COORD_TOKEN": "coord-unico-0123456789abcdef",
    }
    for k, v in base_env.items():
        monkeypatch.setenv(k, v)

    provider = EnvironmentSecretProvider()
    resolved = validate_startup_secrets(provider, app_env="production")
    assert resolved["SURREAL_BACKUP_PASSWORD"] == base_env["SURREAL_BACKUP_PASSWORD"]

    # Reutilizar senha da aplicação para backup deve falhar fechado
    monkeypatch.setenv("SURREAL_BACKUP_PASSWORD", base_env["SURREAL_PASSWORD"])
    with pytest.raises(SecretConfigurationError, match="reutilizar"):
        validate_independent_credentials(provider)

    # Reutilizar APP_SECRET em EGRESS_SHARED_TOKEN deve falhar
    monkeypatch.setenv("SURREAL_BACKUP_PASSWORD", base_env["SURREAL_BACKUP_PASSWORD"])
    monkeypatch.setenv("EGRESS_SHARED_TOKEN", base_env["APP_SECRET"])
    with pytest.raises(SecretConfigurationError, match="reutilizar"):
        validate_startup_secrets(provider, app_env="production")

    # cli.db bootstrap exige senhas independentes sem fallback
    import asyncio

    from open_notebook.cli.db import _bootstrap

    monkeypatch.setenv("SURREAL_MIGRATION_PASSWORD", base_env["SURREAL_PASSWORD"])
    monkeypatch.setenv("SURREAL_APP_PASSWORD", base_env["SURREAL_PASSWORD"])
    assert asyncio.run(_bootstrap()) == 1


def test_release_010_persistence_concurrency_patches_and_backup_quiesce(tmp_path: pathlib.Path) -> None:
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    admin = rt.auth.bootstrap_superadmin(
        username="gate.admin",
        full_name="Admin Gate",
        password="frase-super-secreta-gate-2026",
    )
    _, raw_tok, _sess = rt.auth.login_local(
        username="gate.admin",
        password="frase-super-secreta-gate-2026",
    )

    # Revogação concorrente não pode ser desfeita por authenticate_session
    rt.auth.revoke_all_user_sessions(admin.id, reason="teste_concorrente", actor_id=admin.id)
    with pytest.raises(Exception):
        rt.auth.authenticate_session(raw_tok)

    # Flags de sistema independentes não se sobrescrevem
    rt.set_system_flag(maintenance_mode=True)
    rt.set_system_flag(uploads_blocked=True)
    assert rt.maintenance_mode is True
    assert rt.uploads_blocked is True
    rt.set_system_flag(maintenance_mode=False)
    assert rt.maintenance_mode is False
    assert rt.uploads_blocked is True

    # Atualizações concorrentes parciais em documentos não se anulam
    lib1 = rt.library.create_library(actor_id=admin.id, name="Lib 1", kind=LibraryKind.PRIVATE)
    lib2 = rt.library.create_library(actor_id=admin.id, name="Lib 2", kind=LibraryKind.PRIVATE)
    doc, _ = rt.library.upload_document(
        actor_id=admin.id,
        library_id=lib1.id,
        filename="contrato.txt",
        content=b"conteudo confidencial de teste",
    )

    def _move() -> None:
        rt.library.move_document(actor_id=admin.id, document_id=doc.id, target_library_id=lib2.id)

    def _classify() -> None:
        rt.library.change_classification(
            actor_id=admin.id,
            document_id=doc.id,
            new_classification=DataClassification.RESTRICTED,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_move)
        f2 = pool.submit(_classify)
        f1.result()
        f2.result()

    final_doc = rt.library.documents[doc.id]
    assert final_doc.library_id == lib2.id
    assert final_doc.classification == DataClassification.RESTRICTED

    # Backup quiesce bloqueia mutações na API HTTP com 503 Retry-After
    app = create_bucketows_app(runtime=rt)
    client = TestClient(app)
    _, admin_tok, admin_sess = rt.auth.login_local(
        username="gate.admin",
        password="frase-super-secreta-gate-2026",
    )
    client.cookies.set(SESSION_COOKIE_NAME, admin_tok)
    client.cookies.set(CSRF_COOKIE_NAME, admin_sess.csrf_token)
    headers = {"X-CSRF-Token": admin_sess.csrf_token}

    rt.set_backup_quiesce(active=True, holder="test-backup", ttl_seconds=60)
    resp = client.post(
        "/api/v1/libraries",
        json={"name": "Bloqueada", "kind": "private"},
        headers=headers,
    )
    assert resp.status_code == 503
    assert resp.headers.get("retry-after") == "5"
    rt.set_backup_quiesce(active=False, holder="test-backup")

    resp_ok = client.post(
        "/api/v1/libraries",
        json={"name": "Liberada", "kind": "private"},
        headers=headers,
    )
    assert resp_ok.status_code == 201

    # Garantir que status bloqueado persiste via patch
    u2 = rt.auth.create_user(
        username="gate.user2",
        full_name="User 2",
        password="frase-user2-gate-segura-2026",
        actor_id=admin.id,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=u2.id,
            role_id="role:reader",
            scope_type=ScopeType.LIBRARY,
            scope_id=lib2.id,
            granted_by=admin.id,
        ),
        actor_permissions=rt.pdp.get_system_permissions(admin.id),
    )
    rt.auth.set_user_status(u2.id, UserStatus.BLOCKED, actor_id=admin.id)
    assert rt.auth.users[u2.id].status == UserStatus.BLOCKED


def test_rg03_backup_quiesce_endpoints_exclusive_lock_renew_and_script_fail_closed(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RG03-002: garante aquisição exclusiva, renovação pelo titular, proteção contra liberação indevida e fail-closed."""
    coord_token = "coord-token-rg03-seguro-0123456789"
    monkeypatch.setenv("BACKUP_COORD_TOKEN", coord_token)
    rt = BucketOWSRuntime(persist=False, storage_root=tmp_path)
    app = create_bucketows_app(runtime=rt)
    client = TestClient(app)

    hdr = {"X-Backup-Coord-Token": coord_token}
    acq = client.post("/api/v1/internal/backup/quiesce?ttl_seconds=60&holder=bkp-1", headers=hdr)
    assert acq.status_code == 200 and acq.json()["quiesce_active"] is True

    # Segundo backup concorrente não pode roubar trava ativa
    conflict = client.post("/api/v1/internal/backup/quiesce?ttl_seconds=60&holder=bkp-2", headers=hdr)
    assert conflict.status_code == 409

    # Renovação funciona para o titular e é negada para outro holder
    renew_ok = client.post("/api/v1/internal/backup/renew?ttl_seconds=90&holder=bkp-1", headers=hdr)
    assert renew_ok.status_code == 200
    renew_bad = client.post("/api/v1/internal/backup/renew?ttl_seconds=90&holder=bkp-2", headers=hdr)
    assert renew_bad.status_code == 409

    # Operação de manutenção não libera a trava de backup ativa
    rt.set_system_flag(maintenance_mode=True)
    rt.set_system_flag(maintenance_mode=False)
    assert rt.is_backup_quiesce_active() is True

    # Liberação por outro holder é rejeitada com 403
    wrong_rel = client.post("/api/v1/internal/backup/resume?holder=bkp-2", headers=hdr)
    assert wrong_rel.status_code == 403
    assert rt.is_backup_quiesce_active() is True

    # Titular consegue liberar
    ok_rel = client.post("/api/v1/internal/backup/resume?holder=bkp-1", headers=hdr)
    assert ok_rel.status_code == 200 and ok_rel.json()["quiesce_active"] is False

    # Confirma que scripts/backup não mascara erro em processing_job e possui loop de renovação
    backup_script = (pathlib.Path(__file__).resolve().parent.parent.parent / "scripts" / "backup").read_text(
        encoding="utf-8"
    )
    assert "/api/v1/internal/backup/renew" in backup_script
    assert "|| echo '0'" not in backup_script
    assert "|| echo '[[]]'" not in backup_script


def test_rg04_backup_fencing_token_network_drop_and_writes_blocked(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RG04-006 (#10, #11, #12, #15): valida fencing tokens nos endpoints e abort seguro em scripts/backup."""
    coord_token = "coord-token-rg04-seguro-0123456789"
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("BACKUP_COORD_TOKEN", coord_token)
    rt = BucketOWSRuntime(persist=False, storage_root=tmp_path)
    app = create_bucketows_app(runtime=rt)
    client = TestClient(app)
    hdr = {"X-Backup-Coord-Token": coord_token}

    # RT prepare: cria sessão autenticada ANTES da janela de quiesce (login é escritor e
    # fica bloqueado durante o snapshot consistente); o upload durante a janela é bloqueado.
    admin = rt.auth.bootstrap_superadmin(
        username="admin_rg04",
        full_name="Admin RG04",
        password="FraseSuperSeguraAdminRG04!",
    )
    lib = rt.library.create_library(actor_id=admin.id, name="Cofre RG04")
    user_client = TestClient(app)
    login_resp = user_client.post(
        "/api/v1/auth/login",
        json={"username": "admin_rg04", "password": "FraseSuperSeguraAdminRG04!"},
    )
    assert login_resp.status_code == 200
    csrf_tok = login_resp.json().get("csrf_token") or user_client.cookies.get("bucketows_csrf") or ""

    # Aquisição retorna owner_token e fencing_token monotônico
    acq1 = client.post("/api/v1/internal/backup/quiesce?ttl_seconds=60&holder=bkp-rg04-1", headers=hdr)
    assert acq1.status_code == 200
    d1 = acq1.json()
    assert d1["owner_token"]
    assert d1["fencing_token"] >= 1

    # Tokens de coordenação em query string são rejeitados (RG05-015)
    q_leak = client.post(
        f"/api/v1/internal/backup/renew?ttl_seconds=60&holder=bkp-rg04-1&owner_token={d1['owner_token']}&fencing_token={d1['fencing_token']}",
        headers=hdr,
    )
    assert q_leak.status_code == 400

    # Renovação falha com owner_token inválido ou fencing_token desatualizado (via headers)
    bad_tok = client.post(
        "/api/v1/internal/backup/renew?ttl_seconds=60&holder=bkp-rg04-1",
        headers={
            **hdr,
            "X-Backup-Owner-Token": "errado",
            "X-Backup-Fencing-Token": str(d1["fencing_token"]),
        },
    )
    assert bad_tok.status_code == 409

    bad_fence = client.post(
        "/api/v1/internal/backup/renew?ttl_seconds=60&holder=bkp-rg04-1",
        headers={
            **hdr,
            "X-Backup-Owner-Token": d1["owner_token"],
            "X-Backup-Fencing-Token": "0",
        },
    )
    assert bad_fence.status_code == 409

    # Renovação com tokens válidos funciona
    good_renew = client.post(
        "/api/v1/internal/backup/renew?ttl_seconds=60&holder=bkp-rg04-1",
        headers={
            **hdr,
            "X-Backup-Owner-Token": d1["owner_token"],
            "X-Backup-Fencing-Token": str(d1["fencing_token"]),
        },
    )
    assert good_renew.status_code == 200

    # Enquanto backup lock está ativo, uploads via API são bloqueados (RG04-006 #15)
    blocked_upload = user_client.post(
        "/api/v1/documents/upload",
        data={"library_id": lib.id},
        files={"file": ("note.txt", b"teste quiesce", "text/plain")},
        headers={"X-CSRF-Token": csrf_tok},
    )
    assert blocked_upload.status_code in (423, 503)

    # Liberação com owner_token errado é negada (403)
    wrong_rel = client.post(
        "/api/v1/internal/backup/resume?holder=bkp-rg04-1",
        headers={
            **hdr,
            "X-Backup-Owner-Token": "invalido",
            "X-Backup-Fencing-Token": str(d1["fencing_token"]),
        },
    )
    assert wrong_rel.status_code == 403

    # Liberação válida encerra quiesce
    ok_rel = client.post(
        "/api/v1/internal/backup/resume?holder=bkp-rg04-1",
        headers={
            **hdr,
            "X-Backup-Owner-Token": d1["owner_token"],
            "X-Backup-Fencing-Token": str(d1["fencing_token"]),
        },
    )
    assert ok_rel.status_code == 200 and ok_rel.json()["quiesce_active"] is False

    # Garante que scripts/backup valida QUIESCE_LOST_FILE e envia owner_token + fencing_token
    backup_script = (pathlib.Path(__file__).resolve().parent.parent.parent / "scripts" / "backup").read_text(
        encoding="utf-8"
    )
    assert "OWNER_TOKEN" in backup_script
    assert "FENCING_TOKEN" in backup_script
    assert "QUIESCE_LOST_FILE" in backup_script


def test_coolify_deployment_fix01_self_contained_initializers_contracts() -> None:
    """Garante imagens autocontidas dos inicializadores, ausência de bind mounts de scripts e pós-condições."""
    from scripts.validate_compose import main as validate_compose_main

    assert validate_compose_main() == 0

    root = pathlib.Path(__file__).resolve().parent.parent.parent
    coolify = (root / "deploy" / "compose.coolify.yml").read_text(encoding="utf-8")
    test_override = (root / "deploy" / "compose.coolify.test-override.yml").read_text(encoding="utf-8")
    preload = (root / "deploy" / "compose.model-preload.yml").read_text(encoding="utf-8")
    for name, txt in (
        ("compose.coolify.yml", coolify),
        ("compose.coolify.test-override.yml", test_override),
        ("compose.model-preload.yml", preload),
    ):
        assert "../scripts/" not in txt, f"{name} não pode conter bind mount de ../scripts/"

    init_df = (root / "docker" / "init.Dockerfile").read_text(encoding="utf-8")
    model_df = (root / "docker" / "model-init.Dockerfile").read_text(encoding="utf-8")
    tr_df = (root / "docker" / "transcriber.Dockerfile").read_text(encoding="utf-8")

    assert "FROM alpine:3.21" in init_df
    assert "COPY scripts/init-stack /usr/local/bin/init-stack" in init_df
    assert "FROM ollama/ollama:0.40.22" in model_df
    assert "COPY scripts/prepare-ollama-models /usr/local/bin/prepare-ollama-models" in model_df
    assert "COPY --chown=10001:10001 scripts/prepare-whisper-model /usr/local/bin/prepare-whisper-model" in tr_df
    assert "USER 10001:10001" in tr_df

    init_sh = (root / "scripts" / "init-stack").read_text(encoding="utf-8")
    model_sh = (root / "scripts" / "prepare-ollama-models").read_text(encoding="utf-8")
    whisper_sh = (root / "scripts" / "prepare-whisper-model").read_text(encoding="utf-8")
    init_code_lines = [ln for ln in init_sh.splitlines() if not ln.lstrip().startswith("#")]
    assert "verify_uid_rw" in init_sh and all("chmod 777" not in ln for ln in init_code_lines)
    assert "verify_model_present" in model_sh and "POSTCHECK_FAILED" in model_sh
    assert "validate_local_model_dir" in whisper_sh and "require_checksums=True" in whisper_sh

    # Rejeita qualquer regressão de bind mount de script no validator
    coolify_cfg = parse_strict_yaml(root / "deploy" / "compose.coolify.yml")
    assert coolify_cfg["services"]["bucketows-db"]["user"] == "10001:10001"
    assert coolify_cfg["services"]["bucketows-init"]["build"]["dockerfile"] == "docker/init.Dockerfile"
    assert coolify_cfg["services"]["bucketows-model-init"]["build"]["dockerfile"] == "docker/model-init.Dockerfile"
    assert coolify_cfg["services"]["bucketows-whisper-init"]["build"]["dockerfile"] == "docker/transcriber.Dockerfile"

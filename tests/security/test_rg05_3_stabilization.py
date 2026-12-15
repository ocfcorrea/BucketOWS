"""Testes de regressão e estabilização do Release Gate 05.3 (FIX-01 a FIX-08)."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, Tuple

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.auth.models import (
    PermissionCatalog,
    ResourcePermissionRule,
    Role,
    RoleAssignment,
    ScopeType,
)
from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.security.headers import (
    LoginRateLimiter,
    _clear_trusted_proxy_host_cache,
    resolve_client_ip,
)
from open_notebook.transcriber.model_store import (
    PINNED_REVISIONS,
    REQUIRED_MODEL_FILES,
    WhisperModelIntegrityError,
    prepare_whisper_model,
    validate_local_model_dir,
)
from open_notebook.transcriber.service import TranscriberService, TranscriptionError
from open_notebook.vault.library import LibraryKind
from open_notebook.vault.quarantine import QuarantineStatus


def _make_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> BucketOWSRuntime:
    monkeypatch.delenv("SURREAL_URL", raising=False)
    monkeypatch.delenv("BOOTSTRAP_TOKEN", raising=False)
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    return BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)


def _login(
    client: TestClient, username: str, password: str, *, headers: Dict[str, str] | None = None
) -> Tuple[TestClient, Dict[str, str]]:
    res = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
        headers=headers or {},
    )
    assert res.status_code == 200, res.text
    csrf = res.json()["csrf_token"]
    return client, {"X-CSRF-Token": csrf}


def test_rg05_3_fix01_service_token_scopes_and_hierarchy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-01: Escopos efetivos = conta ∩ token ∩ recursos ∩ política; sem ampliação silenciosa."""
    rt = _make_runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(
        username="sup_fix01",
        full_name="Superadmin Fix01",
        password="FraseFix01SuperSegura2026!",
    )
    bob = rt.auth.create_user(
        username="bob_fix01",
        full_name="Bob Fix01",
        password="FraseFix01BobSegura2026!",
        actor_id=sup.id,
    )
    sys_admin = rt.auth.create_user(
        username="sys_fix01",
        full_name="SysAdmin Fix01",
        password="FraseFix01SysSegura2026!",
        actor_id=sup.id,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=sys_admin.id,
            role_id="role:system_admin",
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )

    lib1 = rt.library.create_library(actor_id=sup.id, name="Lib Principal", kind=LibraryKind.PRIVATE)
    lib2 = rt.library.create_library(actor_id=sup.id, name="Lib Isolada", kind=LibraryKind.PRIVATE)
    doc1, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib1.id, filename="contrato.txt", content=b"conteudo confidencial"
    )
    doc2, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib2.id, filename="segredo.txt", content=b"outra biblioteca"
    )

    # 1-2. Criar conta de serviço com leitura e emitir token somente leitura
    svc, ro_raw, ro_tok = rt.auth.create_service_token(
        name="integracao-leitura",
        created_by=sup.id,
        scopes={
            PermissionCatalog.LIBRARIES_READ,
            PermissionCatalog.DOCUMENTS_READ,
            PermissionCatalog.DOCUMENTS_READ_METADATA,
            PermissionCatalog.DOCUMENTS_PREVIEW,
        },
        library_ids={lib1.id},
    )

    # Fail-closed: token_scopes=None NUNCA concede acesso para conta de serviço
    assert (
        rt.pdp.evaluate(
            svc.id,
            PermissionCatalog.DOCUMENTS_READ,
            rt.library.document_node(doc1.id),
            token_scopes=None,
        ).allowed
        is False
    )

    # 3. Ampliar escopos da conta de serviço para incluir escrita/exclusão/classificação/diretórios
    rt.auth.update_service_account(
        svc.id,
        actor_id=sup.id,
        scopes={
            PermissionCatalog.LIBRARIES_READ,
            PermissionCatalog.DOCUMENTS_READ,
            PermissionCatalog.DOCUMENTS_READ_METADATA,
            PermissionCatalog.DOCUMENTS_PREVIEW,
            PermissionCatalog.DOCUMENTS_UPLOAD,
            PermissionCatalog.DOCUMENTS_DELETE,
            PermissionCatalog.DOCUMENTS_RESTORE,
            PermissionCatalog.DOCUMENTS_PURGE,
            PermissionCatalog.DOCUMENTS_MOVE,
            PermissionCatalog.DOCUMENTS_MANAGE_ACCESS,
            PermissionCatalog.FOLDERS_CREATE,
            PermissionCatalog.CHATS_CREATE,
        },
        library_ids={lib1.id},
        library_service=rt.library,
    )

    app = create_bucketows_app(runtime=rt)
    api = TestClient(app)
    ro_hdr = {"Authorization": f"Bearer {ro_raw}"}

    # 4. Token antigo continua somente leitura na lib1 e bloqueado na lib2
    assert api.get("/api/v1/documents", params={"library_id": lib1.id}, headers=ro_hdr).status_code == 200
    assert api.get(f"/api/v1/documents/{doc1.id}/preview", headers=ro_hdr).status_code == 200
    assert api.get(f"/api/v1/documents/{doc2.id}/preview", headers=ro_hdr).status_code == 403

    # 5-6. Token antigo NÃO herda novas permissões da conta ampliada
    assert api.delete(f"/api/v1/documents/{doc1.id}", headers=ro_hdr).status_code == 403
    assert (
        api.patch(
            f"/api/v1/documents/{doc1.id}/classification",
            json={"classification": "restricted"},
            headers=ro_hdr,
        ).status_code
        == 403
    )
    assert (
        api.post(
            "/api/v1/folders",
            json={"library_id": lib1.id, "name": "Subpasta"},
            headers=ro_hdr,
        ).status_code
        == 403
    )
    assert (
        api.post(
            f"/api/v1/documents/{doc1.id}/move",
            json={"target_library_id": lib1.id},
            headers=ro_hdr,
        ).status_code
        == 403
    )
    assert api.post(f"/api/v1/documents/{doc1.id}/restore", headers=ro_hdr).status_code == 403
    assert (
        api.delete(
            f"/api/v1/documents/{doc1.id}/purge",
            params={"confirmed": "true"},
            headers=ro_hdr,
        ).status_code
        == 403
    )
    assert (
        api.post(
            "/api/v1/libraries",
            json={"name": "Nova Lib Svc", "kind": "private"},
            headers=ro_hdr,
        ).status_code
        == 403
    )
    assert api.post("/api/v1/chats", json={"title": "Chat Svc"}, headers=ro_hdr).status_code == 403
    # Operações exclusivas de contas humanas são explicitamente negadas para contas de serviço
    assert api.get("/api/v1/auth/sessions", headers=ro_hdr).status_code == 403
    assert api.post("/api/v1/auth/sessions/revoke-all", headers=ro_hdr).status_code == 403
    assert (
        api.post(
            "/api/v1/auth/change-password",
            json={"current_password": "a", "new_password": "NovaSenhaLongaFix01!2026"},
            headers=ro_hdr,
        ).status_code
        == 403
    )

    # 7. Novos tokens respeitam autorização do criador (operador só leitura não pode delegar escrita)
    creator_role = rt.pdp.add_role(
        Role(
            id="role:token_creator_only",
            name="Criador de Tokens",
            description="Apenas cria tokens sem poder revogar.",
            permissions={PermissionCatalog.API_TOKENS_CREATE},
            applicable_scopes={ScopeType.SYSTEM},
        )
    )
    revoker_role = rt.pdp.add_role(
        Role(
            id="role:token_revoker_only",
            name="Revogador de Tokens",
            description="Apenas revoga contas de serviço.",
            permissions={PermissionCatalog.API_TOKENS_REVOKE},
            applicable_scopes={ScopeType.SYSTEM},
        )
    )
    op_create = rt.auth.create_user(
        username="op_create",
        full_name="Operador Create",
        password="FraseFix01CreateSegura2026!",
        actor_id=sup.id,
    )
    op_revoke = rt.auth.create_user(
        username="op_revoke",
        full_name="Operador Revoke",
        password="FraseFix01RevokeSegura2026!",
        actor_id=sup.id,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=op_create.id,
            role_id=creator_role.id,
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=op_create.id,
            role_id="role:reader",
            scope_type=ScopeType.LIBRARY,
            scope_id=lib1.id,
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    rt.pdp.assign_role(
        RoleAssignment(
            subject_type="user",
            subject_id=op_revoke.id,
            role_id=revoker_role.id,
            scope_type=ScopeType.SYSTEM,
            scope_id="system",
            granted_by=sup.id,
        ),
        actor_is_superadmin=True,
    )
    with pytest.raises(PermissionError):
        rt.auth.create_service_token(
            name="escalada",
            created_by=op_create.id,
            scopes={PermissionCatalog.DOCUMENTS_DELETE},
            library_ids={lib1.id},
            library_service=rt.library,
        )

    # 8. Reduzir permissões da conta reduz imediatamente o token existente (interseção)
    rt.auth.update_service_account(
        svc.id,
        actor_id=sup.id,
        scopes={PermissionCatalog.LIBRARIES_READ},
        library_ids={lib1.id},
        library_service=rt.library,
    )
    assert api.get(f"/api/v1/documents/{doc1.id}/preview", headers=ro_hdr).status_code == 403
    assert api.get("/api/v1/libraries", headers=ro_hdr).status_code == 200

    # 9. Revogar token individual sem desativar a conta -> 401
    rt.auth.revoke_api_token(ro_tok.id, actor_id=sup.id)
    assert rt.auth.service_accounts[svc.id].active is True
    assert api.get("/api/v1/libraries", headers=ro_hdr).status_code == 401

    # 10. Desativação via PATCH active=false exige API_TOKENS_REVOKE (operador create-only -> 403; revoker -> 200)
    c_create, hdr_create = _login(TestClient(app), "op_create", "FraseFix01CreateSegura2026!")
    assert (
        c_create.patch(
            f"/api/v1/admin/tokens/{svc.id}",
            json={"active": False},
            headers=hdr_create,
        ).status_code
        == 403
    )
    c_revoke, hdr_revoke = _login(TestClient(app), "op_revoke", "FraseFix01RevokeSegura2026!")
    ok_deact = c_revoke.patch(
        f"/api/v1/admin/tokens/{svc.id}",
        json={"active": False},
        headers=hdr_revoke,
    )
    assert ok_deact.status_code == 200
    assert ok_deact.json()["active"] is False

    # 12. DOCUMENTS_PREVIEW na hierarquia de recuperação (DEC-027):
    # Bob recebe APENAS DOCUMENTS_PREVIEW no doc1; sys_admin (sem preview no doc1) NÃO pode recuperar Bob!
    rt.pdp.add_rule(
        ResourcePermissionRule(
            subject_type="user",
            subject_id=bob.id,
            scope_type=ScopeType.DOCUMENT,
            scope_id=doc1.id,
            permission=PermissionCatalog.DOCUMENTS_PREVIEW,
            effect="allow",
            granted_by=sup.id,
        )
    )
    c_sys, hdr_sys = _login(TestClient(app), "sys_fix01", "FraseFix01SysSegura2026!")
    rec_denied = c_sys.post(
        f"/api/v1/admin/users/{bob.id}/recovery-token",
        json={"step_up_password": "FraseFix01SysSegura2026!"},
        headers=hdr_sys,
    )
    assert rec_denied.status_code == 403


def test_rg05_3_fix02_vault_unlink_failure_and_claim_rollback_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-02 (local): Falha de unlink preserva metadado, reverte claim para pending_delete e permite retomada."""
    rt = _make_runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(
        username="sup_fix02", full_name="Sup Fix02", password="FraseFix02SuperSegura2026!"
    )
    lib = rt.library.create_library(actor_id=sup.id, name="Lib Vault", kind=LibraryKind.PRIVATE)
    doc, _ = rt.library.upload_document(
        actor_id=sup.id, library_id=lib.id, filename="unico.txt", content=b"dados-vault-fix02"
    )
    fobj_id = rt.library.versions[doc.current_version_id].file_object_id
    storage_key = rt.library.file_objects_by_id[fobj_id].storage_key
    phys_path = rt.storage.resolve_safe_path("originals", storage_key)
    assert phys_path.exists()

    # Injeta falha transitória de I/O no unlink físico durante o purge
    orig_delete = rt.storage.delete_original_if_unreferenced

    def _failing_unlink(key: str, ref_count: int) -> bool:
        raise OSError("disco ocupado simulado")

    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", _failing_unlink)
    rt.library.soft_delete_document(actor_id=sup.id, document_id=doc.id)
    # Contrato (RG05.2): purge propaga a falha de I/O ao chamador; o registro permanece recuperável
    with pytest.raises(OSError, match="disco ocupado simulado"):
        rt.library.purge_document(actor_id=sup.id, document_id=doc.id, confirmed=True)

    # Metadado preservado e revertido para pending_delete (sem claim órfão preso em deleting)
    fobj_after = rt.library.file_objects_by_id.get(fobj_id)
    assert fobj_after is not None
    assert fobj_after.quarantine_status == QuarantineStatus.PENDING_DELETE.value
    assert fobj_after.delete_claim_token is None
    assert phys_path.exists()

    # Restaura I/O -> retomada limpa arquivo físico e metadado
    monkeypatch.setattr(rt.storage, "delete_original_if_unreferenced", orig_delete)
    assert rt.library.cleanup_pending_unlinks() == 1
    assert not phys_path.exists()
    assert fobj_id not in rt.library.file_objects_by_id


def test_rg05_3_fix04_trusted_proxies_spoofing_and_bounded_rate_limiter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-04: Cadeia Traefik -> Next.js -> FastAPI, anti-spoofing XFF e rate limiter com memória limitada."""
    _clear_trusted_proxy_host_cache()
    monkeypatch.setenv("TRUSTED_PROXY_IPS", "10.99.0.10/32")
    monkeypatch.setenv("TRUSTED_PROXY_HOSTS", "bucketows-web")

    def _fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "bucketows-web":
            return [(2, 1, 6, "", ("172.30.0.5", 0))]
        raise OSError("host desconhecido")

    monkeypatch.setattr("open_notebook.security.headers.socket.getaddrinfo", _fake_getaddrinfo)
    _clear_trusted_proxy_host_cache()

    def _req(peer: str, headers: Dict[str, str]) -> SimpleNamespace:
        return SimpleNamespace(
            client=SimpleNamespace(host=peer),
            headers={k.lower(): v for k, v in headers.items()},
        )

    # 1. Proxy confiável por hostname (`bucketows-web` = 172.30.0.5) + Traefik (10.99.0.10) + XFF falsificado à esquerda
    req_spoofed = _req(
        "172.30.0.5",
        {"x-forwarded-for": "9.9.9.9, 198.51.100.21, 10.99.0.10"},
    )
    assert resolve_client_ip(req_spoofed) == "198.51.100.21"  # type: ignore[arg-type]

    # 2. Dois clientes distintos atrás do mesmo proxy Next.js/Traefik recebem IPs distintos
    req_client_b = _req(
        "172.30.0.5",
        {"x-forwarded-for": "198.51.100.22, 10.99.0.10"},
    )
    assert resolve_client_ip(req_client_b) == "198.51.100.22"  # type: ignore[arg-type]

    # 3. Proxy não confiável -> ignora X-Forwarded-For completamente
    req_untrusted = _req("203.0.113.77", {"x-forwarded-for": "1.2.3.4"})
    assert resolve_client_ip(req_untrusted) == "203.0.113.77"  # type: ignore[arg-type]

    # 4. Todos os saltos confiáveis -> fallback seguro ao peer (nunca aceita spoof)
    req_all_trusted = _req("172.30.0.5", {"x-forwarded-for": "10.99.0.10, 172.30.0.5"})
    assert resolve_client_ip(req_all_trusted) == "172.30.0.5"  # type: ignore[arg-type]

    # 5. Integração HTTP: falhas de login do cliente A bloqueiam A (429), sem bloquear cliente B pelo mesmo proxy
    rt = _make_runtime(tmp_path, monkeypatch)
    rt.auth.bootstrap_superadmin(
        username="admin_p", full_name="Admin P", password="FraseFix04AdminSegura2026!"
    )
    rt.auth.create_user(
        username="alice_p",
        full_name="Alice P",
        password="FraseFix04AliceSegura2026!",
        actor_id=next(iter(rt.auth.users.keys())),
    )
    # Em TestClient, peer é "testclient" (não IP); testamos a camada de rate limiter com IPs resolvidos
    limiter = LoginRateLimiter(
        max_attempts_per_ip=3,
        max_attempts_per_account=3,
        window_seconds=60,
        base_lockout_seconds=30,
        max_ip_entries=32,
        max_account_entries=32,
        prune_batch_size=16,
        prune_interval_seconds=0.0,
    )
    for _ in range(3):
        limiter.record_failure("alice_p", "198.51.100.21")
    allowed_a, retry_a = limiter.check_allowed("alice_p", "198.51.100.21")
    assert allowed_a is False and retry_a > 0
    allowed_b, retry_b = limiter.check_allowed("alice_p", "198.51.100.22")
    assert allowed_b is True and retry_b == 0

    # 6. check_allowed não cria registros ociosos e limpeza por lote mantém memória limitada (bounded)
    base_now = 10_000.0
    monkeypatch.setattr("open_notebook.security.headers.time.monotonic", lambda: base_now)
    bounded = LoginRateLimiter(
        max_attempts_per_ip=5,
        max_attempts_per_account=5,
        window_seconds=10,
        base_lockout_seconds=5,
        max_ip_entries=24,
        max_account_entries=24,
        prune_batch_size=16,
        prune_interval_seconds=0.0,
    )
    for i in range(100):
        ok, _ = bounded.check_allowed(f"u{i}", f"198.51.100.{i}")
        assert ok is True
    assert len(bounded._ip_attempts) == 0
    assert len(bounded._account_attempts) == 0

    for i in range(80):
        bounded.record_failure(f"u{i}", f"198.51.100.{i}")
    assert len(bounded._ip_attempts) <= 24
    assert len(bounded._account_attempts) <= 24

    # Após expirar a janela, registros antigos são removidos sem crescimento indefinido
    monkeypatch.setattr("open_notebook.security.headers.time.monotonic", lambda: base_now + 60.0)
    for _ in range(4):
        bounded.check_allowed("limpeza", "198.51.100.250")
    assert len(bounded._ip_attempts) == 0
    assert len(bounded._account_attempts) == 0
    _clear_trusted_proxy_host_cache()


def test_rg05_3_fix05_backup_fail_closed_legacy_confirmation_and_verify_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-05: Manifesto antigo sem confirmação Restic é fail-closed até verificação real pelo serviço de backup."""
    rt = _make_runtime(tmp_path, monkeypatch)
    monkeypatch.setenv("BACKUP_ENABLED", "true")

    manifests = tmp_path / "manifests"
    manifests.mkdir()
    now_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    old_stamp = (datetime.now(timezone.utc) - timedelta(hours=72)).strftime("%Y%m%dT%H%M%SZ")

    # 1. Ausência de backup -> backup_stale=True
    empty_health = rt.backup.evaluate_backup_health(manifests_dir=manifests, max_age_hours=24)
    assert empty_health["backup_stale"] is True
    assert empty_health["latest_backup_at"] is None

    # 2. Manifesto legado (consistent=True, SEM restic_snapshot_confirmed) -> FAIL-CLOSED (stale=True!)
    legacy_unverified = manifests / f"manifest-{now_stamp}.json"
    legacy_unverified.write_text(
        json.dumps(
            {
                "timestamp_utc": now_stamp,
                "consistent": True,
                "quiesce_coordinated": True,
                "vault_originals_count": 3,
            }
        ),
        encoding="utf-8",
    )
    leg_health = rt.backup.evaluate_backup_health(manifests_dir=manifests, max_age_hours=24)
    assert leg_health["backup_stale"] is True
    assert leg_health["latest_backup_at"] is None
    assert leg_health["unverified_legacy_count"] == 1
    assert leg_health["confirmed_snapshot_count"] == 0

    # 3. Manifesto recente de tentativa malsucedida + repositório indisponível
    (manifests / ".backup_status.json").write_text(
        json.dumps(
            {
                "stage": "repository_unavailable",
                "status": "failed",
                "timestamp_utc": now_stamp,
            }
        ),
        encoding="utf-8",
    )
    repo_down_health = rt.backup.evaluate_backup_health(manifests_dir=manifests, max_age_hours=24)
    assert repo_down_health["backup_stale"] is True
    assert repo_down_health["latest_attempt_failed"] is True
    assert repo_down_health["repository_available"] is False

    # 4. Snapshot expirado (> max_age_hours) -> stale=True mesmo confirmado
    expired_mf = manifests / f"manifest-{old_stamp}.json"
    expired_mf.write_text(
        json.dumps(
            {
                "timestamp_utc": old_stamp,
                "consistent": True,
                "restic_snapshot_confirmed": True,
                "restic_snapshot_id": "oldsnap1",
                "integrity_verified": True,
            }
        ),
        encoding="utf-8",
    )
    exp_health = rt.backup.evaluate_backup_health(manifests_dir=manifests, max_age_hours=24)
    assert exp_health["backup_stale"] is True
    assert exp_health["confirmed_snapshot_count"] == 1

    # 5. Executa scripts/verify-backup real (via bash + stub restic) para reconciliar manifesto legado:
    # - stamp presente no Restic -> confirmado com restic_snapshot_id
    # - stamp ausente no Restic -> marcado restic_snapshot_confirmed=false sem apagar o arquivo
    bash_bin = shutil.which("bash")
    jq_bin = shutil.which("jq")
    if bash_bin and jq_bin:
        missing_stamp = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y%m%dT%H%M%SZ")
        legacy_missing = manifests / f"manifest-{missing_stamp}.json"
        legacy_missing.write_text(
            json.dumps({"timestamp_utc": missing_stamp, "consistent": True}),
            encoding="utf-8",
        )
        fake_bin = tmp_path / "fakebin"
        fake_bin.mkdir()
        stub_restic = fake_bin / "restic"
        stub_restic.write_text(
            "#!/usr/bin/env bash\n"
            f'if [[ "$*" == *"stamp:{now_stamp}"* ]]; then\n'
            '  echo \'[{"id":"1122334455667788","short_id":"11223344"}]\'\n'
            "  exit 0\n"
            "fi\n"
            'if [[ "$*" == *"snapshots"* && "$*" == *"--json"* ]]; then\n'
            "  echo '[]'\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        stub_restic.chmod(0o755)
        repo_root = Path(__file__).resolve().parent.parent.parent
        env = {
            "PATH": f"{fake_bin}:{shutil.os.environ.get('PATH', '')}",
            "RESTIC_REPOSITORY": str(tmp_path / "restic-repo"),
            "RESTIC_PASSWORD": "test-restic-pass-fix05-0123456789",
            "BACKUP_MANIFESTS_DIR": str(manifests),
        }
        proc = subprocess.run(
            [bash_bin, str(repo_root / "scripts" / "verify-backup")],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert legacy_unverified.exists() and legacy_missing.exists()
        confirmed_data = json.loads(legacy_unverified.read_text(encoding="utf-8"))
        unconfirmed_data = json.loads(legacy_missing.read_text(encoding="utf-8"))
        assert confirmed_data["restic_snapshot_confirmed"] is True
        assert confirmed_data["restic_snapshot_id"] == "11223344"
        assert unconfirmed_data["restic_snapshot_confirmed"] is False
        assert unconfirmed_data["stage"] == "unconfirmed_no_snapshot"

        after_verify = rt.backup.evaluate_backup_health(manifests_dir=manifests, max_age_hours=24)
        assert after_verify["backup_stale"] is False
        assert after_verify["confirmed_snapshot_count"] == 2
        assert after_verify["latest_integrity_verified_at"] is not None


def test_rg05_3_fix06_whisper_atomic_staging_offline_redeploy_and_gpu_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-06: Staging isolado, ativação atômica, redeploy offline, corrupção e bloqueio GPU experimental."""
    models_root = tmp_path / "whisper_models"
    rev_a = PINNED_REVISIONS["tiny"]
    rev_b = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    def _populate_valid_model(staging: Path, model_name: str, ref: str) -> None:
        for fname in REQUIRED_MODEL_FILES:
            (staging / fname).write_bytes(f"{model_name}:{ref}:{fname}".encode("utf-8"))

    # 1. Instalação inicial
    active = prepare_whisper_model(
        model_name="tiny",
        model_dir=models_root,
        revision=rev_a,
        allow_download=True,
        strict=True,
        downloader=_populate_valid_model,
        verify_load=lambda d: None,
    )
    assert active == models_root / "local-tiny"
    meta = json.loads((active / ".model_meta.json").read_text(encoding="utf-8"))
    assert meta["revision"] == rev_a
    assert meta["upstream_trusted_hashes_verified"] is False
    assert meta["hash_verification_scope"] == "local_post_download_only"
    assert not list(models_root.glob(".staging-*"))

    # 2. Redeploy offline reutiliza cache válido sem acionar downloader
    called = {"dl": 0}

    def _must_not_download(*_args, **_kwargs) -> None:
        called["dl"] += 1
        raise AssertionError("Downloader não deveria ser chamado em redeploy offline com cache válido")

    active_offline = prepare_whisper_model(
        model_name="tiny",
        model_dir=models_root,
        revision=rev_a,
        allow_download=False,
        strict=True,
        downloader=_must_not_download,
        verify_load=lambda d: None,
    )
    assert active_offline == active
    assert called["dl"] == 0

    # 3. Falha parcial / download interrompido ao atualizar para revisão B -> modelo A permanece 100% íntegro
    def _interrupted_download(staging: Path, model_name: str, ref: str) -> None:
        (staging / "config.json").write_bytes(b'{"partial":true}')
        raise ConnectionError("queda de rede simulada no meio do download")

    with pytest.raises(ConnectionError):
        prepare_whisper_model(
            model_name="tiny",
            model_dir=models_root,
            revision=rev_b,
            allow_download=True,
            strict=True,
            downloader=_interrupted_download,
            verify_load=lambda d: None,
        )
    # Modelo A intacto e staging limpo!
    validated_a = validate_local_model_dir(active, expected_model_name="tiny", expected_revision=rev_a)
    assert validated_a["revision"] == rev_a
    assert (active / "model.bin").read_bytes() == f"tiny:{rev_a}:model.bin".encode("utf-8")
    assert not list(models_root.glob(".staging-*"))

    # 4. Modelo incompleto baixado no staging -> rejeitado e modelo A preservado
    def _incomplete_download(staging: Path, model_name: str, ref: str) -> None:
        (staging / "model.bin").write_bytes(b"only-bin")

    with pytest.raises(WhisperModelIntegrityError):
        prepare_whisper_model(
            model_name="tiny",
            model_dir=models_root,
            revision=rev_b,
            allow_download=True,
            strict=True,
            downloader=_incomplete_download,
            verify_load=lambda d: None,
        )
    assert (active / ".revision").read_text(encoding="utf-8").strip() == rev_a

    # 5. Atualização bem-sucedida A -> B
    updated = prepare_whisper_model(
        model_name="tiny",
        model_dir=models_root,
        revision=rev_b,
        allow_download=True,
        strict=True,
        downloader=_populate_valid_model,
        verify_load=lambda d: None,
    )
    assert updated == active
    assert (active / ".revision").read_text(encoding="utf-8").strip() == rev_b
    assert (active / "model.bin").read_bytes() == f"tiny:{rev_b}:model.bin".encode("utf-8")

    # 6. Arquivo corrompido em disco -> rejeitado por validate_local_model_dir e TranscriberService
    (active / "model.bin").write_bytes(b"corrompido!!!")
    with pytest.raises(WhisperModelIntegrityError):
        validate_local_model_dir(active, expected_model_name="tiny", expected_revision=rev_b)

    monkeypatch.setenv("WHISPER_MODEL_REVISION", rev_b)
    svc = TranscriberService(
        model_size="tiny",
        device="cpu",
        compute_type="int8",
        model_path=str(models_root),
        local_files_only=True,
    )
    with pytest.raises(TranscriptionError):
        svc._get_whisper_model()

    # 7. Modelo incompleto (apenas model.bin sem demais arquivos obrigatórios) -> rejeitado pelo TranscriberService
    inc_root = tmp_path / "whisper_incomplete"
    inc_dir = inc_root / "local-tiny"
    inc_dir.mkdir(parents=True)
    (inc_dir / "model.bin").write_bytes(b"bin-sozinho")
    svc_inc = TranscriberService(
        model_size="tiny",
        device="cpu",
        compute_type="int8",
        model_path=str(inc_root),
        local_files_only=True,
    )
    with pytest.raises(TranscriptionError):
        svc_inc._get_whisper_model()

    # 8. Modo estrito rejeita modelo desconhecido sem revisão fixada
    monkeypatch.delenv("WHISPER_MODEL_REVISION", raising=False)
    with pytest.raises(WhisperModelIntegrityError):
        prepare_whisper_model(
            model_name="modelo-custom-sem-pin",
            model_dir=tmp_path / "strict_test",
            revision=None,
            allow_download=True,
            strict=True,
            downloader=_populate_valid_model,
            verify_load=lambda d: None,
        )

    # 9. Gate GPU experimental impede ativação inadvertida de WHISPER_DEVICE=cuda sem opt-in explícito
    from commands.transcriber_worker import BucketOWSTranscriberWorker

    dummy_backend = SimpleNamespace(
        select_all=lambda *a, **kw: [],
        upsert_model=lambda *a, **kw: None,
        delete_where=lambda *a, **kw: None,
        query=lambda *a, **kw: [],
        query_with_retry=lambda *a, **kw: [],
        get_by_id=lambda *a, **kw: None,
    )
    monkeypatch.setenv("WHISPER_DEVICE", "cuda")
    monkeypatch.delenv("WHISPER_ALLOW_EXPERIMENTAL_GPU", raising=False)
    with pytest.raises(RuntimeError, match="experimental"):
        BucketOWSTranscriberWorker(backend=dummy_backend)  # type: ignore[arg-type]


def test_rg05_3_fix08_crypto_key_preservation_spaces_rotation_and_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-08: Preserva exatamente bytes/espaços das chaves na rotação e reinicialização do runtime."""
    old_secret_with_spaces = "  chave-antiga-espacos-extremidades-2026!  "
    old_secret_special = "  chave,com=delimitadores:especiais!  "
    new_secret = "  chave-nova-rotacionada-2026!  "

    # 1-2. Cifra com chave antiga contendo espaços nas extremidades
    ring_v1 = KeyRing.from_env(active_secret=old_secret_with_spaces, active_key_id="k1", previous_raw="")
    cipher_v1 = SecretCipher(ring_v1)
    ct_old = cipher_v1.encrypt("sk-segredo-producao-v1", context="provider:openai")

    ring_sp = KeyRing.from_env(active_secret=old_secret_special, active_key_id="k0", previous_raw="")
    ct_special = SecretCipher(ring_sp).encrypt("sk-segredo-especial-k0", context="provider:anthropic")

    # 3-5. Rotaciona para k2 usando formato delimitado `k1=<segredo com espaços>` (sem strip no valor!)
    ring_delim = KeyRing.from_env(
        active_secret=new_secret,
        active_key_id="k2",
        previous_raw=f"k1={old_secret_with_spaces}",
    )
    cipher_delim = SecretCipher(ring_delim)
    assert cipher_delim.decrypt(ct_old, context="provider:openai") == "sk-segredo-producao-v1"
    assert cipher_delim.needs_rotation(ct_old) is True
    ct_new = cipher_delim.encrypt("sk-segredo-producao-v2", context="provider:openai")
    assert cipher_delim.decrypt(ct_new, context="provider:openai") == "sk-segredo-producao-v2"
    assert cipher_delim.needs_rotation(ct_new) is False

    # 6-7. Rotaciona usando representação JSON canônica (suporta espaços, vírgula, `=`, `:`)
    prev_json = json.dumps({"k1": old_secret_with_spaces, "k0": old_secret_special})
    ring_json = KeyRing.from_env(active_secret=new_secret, active_key_id="k2", previous_raw=prev_json)
    cipher_json = SecretCipher(ring_json)
    assert cipher_json.decrypt(ct_old, context="provider:openai") == "sk-segredo-producao-v1"
    assert cipher_json.decrypt(ct_special, context="provider:anthropic") == "sk-segredo-especial-k0"
    assert cipher_json.decrypt(ct_new, context="provider:openai") == "sk-segredo-producao-v2"

    # 8-9. Simula reinicialização completa do BucketOWSRuntime com chaves via env (incluindo espaços)
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", new_secret)
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID", "k2")
    monkeypatch.setenv("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS", prev_json)
    rt_restarted = _make_runtime(tmp_path / "rt_restart", monkeypatch)
    assert rt_restarted.cipher.decrypt(ct_old, context="provider:openai") == "sk-segredo-producao-v1"
    assert rt_restarted.cipher.decrypt(ct_special, context="provider:anthropic") == "sk-segredo-especial-k0"
    assert rt_restarted.cipher.decrypt(ct_new, context="provider:openai") == "sk-segredo-producao-v2"
    ct_after = rt_restarted.cipher.encrypt("sk-novo-pos-restart", context="provider:openai")
    assert rt_restarted.cipher.decrypt(ct_after, context="provider:openai") == "sk-novo-pos-restart"

    # 10. Rejeição estrita de configurações inválidas sem sobrescrever dados
    with pytest.raises(ValueError, match="duplicado"):
        KeyRing.from_env(
            active_secret=new_secret,
            active_key_id="k2",
            previous_raw='{"k1": "segredo-a-123456", "k1": "segredo-b-123456"}',
        )
    with pytest.raises(ValueError, match="Entrada vazia"):
        KeyRing.from_env(
            active_secret=new_secret,
            active_key_id="k2",
            previous_raw="k1=segredo-a,,k0=segredo-b",
        )
    with pytest.raises(ValueError, match="Colisão"):
        KeyRing.from_env(
            active_secret=new_secret,
            active_key_id="k2",
            previous_raw='{"k2": "segredo-colisao"}',
        )
    with pytest.raises(ValueError):
        KeyRing.from_env(
            active_secret=new_secret,
            active_key_id="k2:invalido",
            previous_raw="",
        )
    with pytest.raises(ValueError, match="Segredo vazio"):
        KeyRing.from_env(
            active_secret=new_secret,
            active_key_id="k2",
            previous_raw="k1=",
        )
    # Dados anteriores continuam 100% íntegros após tentativas inválidas
    assert rt_restarted.cipher.decrypt(ct_old, context="provider:openai") == "sk-segredo-producao-v1"

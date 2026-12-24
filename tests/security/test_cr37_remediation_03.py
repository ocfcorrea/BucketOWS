"""Regressões CR37-REMEDIATION-03: JWT auto, Vault/leases, fila, CLI, MFA e contratos HTTP."""

from __future__ import annotations

import base64
import io
import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.cli import maintenance as cli_maint
from open_notebook.database import repository as repo_mod
from open_notebook.database import state_store as store_mod
from open_notebook.security.crypto import KeyRing, SecretCipher
from open_notebook.vault.library import (
    LibraryKind,
    UploadPersistenceIndeterminateError,
)


def _jwt_with_payload(payload: dict[str, Any], *, ttl: int = 3600) -> str:
    body = dict(payload)
    body.setdefault("exp", int(time.time()) + ttl)
    raw = json.dumps(body).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"eyJhbGciOiJub25lIn0.{b64}.sig"


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tag: str) -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    return BucketOWSRuntime(storage_root=str(tmp_path / f"vault_{tag}"), persist=False)


def _clear_auth_caches(*, url: str, username: str, password: str) -> None:
    for scope in ("root", "db:ns:db"):
        store_mod.invalidate_token(
            store_mod.credential_cache_key(
                url=url, username=username, password=password, scope=scope
            ),
            store_mod.get_cached_token(store_mod.credential_cache_key(
                url=url, username=username, password=password, scope=scope
            )) or "",
        )
        repo_mod.invalidate_token(
            repo_mod.credential_cache_key(
                url=url, username=username, password=password, scope=scope
            ),
            repo_mod.get_cached_token(repo_mod.credential_cache_key(
                url=url, username=username, password=password, scope=scope
            )) or "",
        )


def _set_jwt_env(monkeypatch: pytest.MonkeyPatch, *, scope: str) -> None:
    monkeypatch.setenv("SURREAL_AUTH_SCOPE", scope)
    monkeypatch.setenv("SURREAL_USER", "usr")
    monkeypatch.setenv("SURREAL_PASSWORD", "pwd")
    monkeypatch.setenv("SURREAL_PASS", "pwd")
    monkeypatch.setenv("SURREAL_NAMESPACE", "ns")
    monkeypatch.setenv("SURREAL_DATABASE", "db")
    monkeypatch.setenv("SURREAL_URL", "ws://127.0.0.1:18000/rpc")


@pytest.mark.asyncio
async def test_cr37_03_async_auto_jwt_prefers_database_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_jwt_env(monkeypatch, scope="auto")
    url = repo_mod.get_database_url()
    _clear_auth_caches(url=url, username="usr", password="pwd")
    db_key = repo_mod.credential_cache_key(
        url=url, username="usr", password="pwd", scope="db:ns:db"
    )
    root_key = repo_mod.credential_cache_key(
        url=url, username="usr", password="pwd", scope="root"
    )
    root_token = _jwt_with_payload({"scope": "root"})
    db_token = _jwt_with_payload({"scope": "db"})
    repo_mod.store_token(root_key, root_token)

    events: list[tuple[str, Any]] = []

    class _FakeAsyncSurreal:
        def __init__(self, url: str) -> None:
            self.url = url

        async def authenticate(self, token: str) -> None:
            events.append(("authenticate", token))

        async def signin(self, creds: dict[str, Any]) -> str:
            events.append(("signin", dict(creds)))
            assert "namespace" in creds and "database" in creds
            return db_token

        async def use(self, ns: str, db: str) -> None:
            events.append(("use", (ns, db)))

        async def close(self) -> None:
            events.append(("close", None))

    monkeypatch.setattr(repo_mod, "AsyncSurreal", _FakeAsyncSurreal)
    try:
        async with repo_mod.db_connection():
            pass
        signins = [e for e in events if e[0] == "signin"]
        auths = [e for e in events if e[0] == "authenticate"]
        assert len(signins) == 1
        assert signins[0][1]["namespace"] == "ns"
        assert signins[0][1]["database"] == "db"
        # O root em cache jamais decide a tentativa de banco no modo auto.
        assert auths == []
        assert repo_mod.get_cached_token(db_key) == db_token
    finally:
        _clear_auth_caches(url=url, username="usr", password="pwd")


@pytest.mark.asyncio
async def test_cr37_03_async_auto_uses_db_cache_and_root_only_after_db_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_jwt_env(monkeypatch, scope="auto")
    url = repo_mod.get_database_url()
    _clear_auth_caches(url=url, username="usr", password="pwd")
    db_key = repo_mod.credential_cache_key(
        url=url, username="usr", password="pwd", scope="db:ns:db"
    )
    root_key = repo_mod.credential_cache_key(
        url=url, username="usr", password="pwd", scope="root"
    )
    root_token = _jwt_with_payload({"scope": "root"})
    db_token = _jwt_with_payload({"scope": "db"})
    repo_mod.store_token(root_key, root_token)
    repo_mod.store_token(db_key, db_token)
    events: list[tuple[str, Any]] = []

    class _FakeAsyncSurreal:
        def __init__(self, url: str) -> None:
            self.url = url

        async def authenticate(self, token: str) -> None:
            events.append(("authenticate", token))

        async def signin(self, creds: dict[str, Any]) -> str:
            raise AssertionError("SIGNIN não deve ocorrer com cache de banco válido")

        async def use(self, ns: str, db: str) -> None:
            events.append(("use", (ns, db)))

        async def close(self) -> None:
            pass

    monkeypatch.setattr(repo_mod, "AsyncSurreal", _FakeAsyncSurreal)
    try:
        async with repo_mod.db_connection():
            pass
        assert events[0] == ("authenticate", db_token)
        assert ("authenticate", root_token) not in events
    finally:
        _clear_auth_caches(url=url, username="usr", password="pwd")

    # Fallback root ocorre somente após a recusa real do login de banco.
    repo_mod.store_token(root_key, root_token)
    root_events: list[tuple[str, Any]] = []

    class _FallbackAsyncSurreal:
        def __init__(self, url: str) -> None:
            self.url = url
            self.signins = 0

        async def authenticate(self, token: str) -> None:
            root_events.append(("authenticate", token))

        async def signin(self, creds: dict[str, Any]) -> str:
            self.signins += 1
            root_events.append(("signin", dict(creds)))
            raise RuntimeError("authentication failed")

        async def use(self, ns: str, db: str) -> None:
            root_events.append(("use", (ns, db)))

        async def close(self) -> None:
            pass

    monkeypatch.setattr(repo_mod, "AsyncSurreal", _FallbackAsyncSurreal)
    try:
        async with repo_mod.db_connection():
            pass
        signins = [e for e in root_events if e[0] == "signin"]
        assert len(signins) == 1 and "namespace" in signins[0][1]
        assert ("authenticate", root_token) in root_events
    finally:
        _clear_auth_caches(url=url, username="usr", password="pwd")


@pytest.mark.parametrize(
    "scenario",
    ["root_cached_db_available", "both_cached", "root_fallback", "root_cached_fallback"],
)
def test_cr37_03_sync_auto_scope_preference(
    monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    _set_jwt_env(monkeypatch, scope="auto")
    url = "ws://127.0.0.1:18000/rpc"
    _clear_auth_caches(url=url, username="usr", password="pwd")
    db_key = store_mod.credential_cache_key(
        url=url, username="usr", password="pwd", scope="db:ns:db"
    )
    root_key = store_mod.credential_cache_key(
        url=url, username="usr", password="pwd", scope="root"
    )
    root_token = _jwt_with_payload({"scope": "root"})
    db_token = _jwt_with_payload({"scope": "db"})
    if scenario in ("root_cached_db_available", "both_cached", "root_cached_fallback"):
        store_mod.store_token(root_key, root_token)
    if scenario == "both_cached":
        store_mod.store_token(db_key, db_token)

    events: list[tuple[str, Any]] = []

    class _FakeSyncSurreal:
        def __init__(self, url: str) -> None:
            self.url = url

        def authenticate(self, token: str) -> None:
            events.append(("authenticate", token))

        def signin(self, creds: dict[str, Any]) -> str:
            events.append(("signin", dict(creds)))
            if scenario in ("root_fallback", "root_cached_fallback"):
                if "namespace" in creds:
                    raise RuntimeError("authentication failed")
                return root_token
            assert "namespace" in creds and "database" in creds
            return db_token

        def use(self, ns: str, db: str) -> None:
            events.append(("use", (ns, db)))

        def close(self) -> None:
            pass

    monkeypatch.setattr(store_mod, "Surreal", _FakeSyncSurreal)
    backend = store_mod.SurrealBackend(
        url=url,
        namespace="ns",
        database="db",
        username="usr",
        password="pwd",
        auth_scope="auto",
    )
    try:
        backend._get_conn()
        if scenario == "both_cached":
            assert events[0] == ("authenticate", db_token)
            assert ("authenticate", root_token) not in events
            assert not any(e[0] == "signin" for e in events)
        elif scenario == "root_cached_db_available":
            signins = [e for e in events if e[0] == "signin"]
            assert len(signins) == 1 and "namespace" in signins[0][1]
            assert ("authenticate", root_token) not in events
        elif scenario == "root_fallback":
            signins = [e for e in events if e[0] == "signin"]
            assert len(signins) == 2
            assert "namespace" in signins[0][1]
            assert "namespace" not in signins[1][1]
            assert not any(e[0] == "authenticate" for e in events)
        else:
            signins = [e for e in events if e[0] == "signin"]
            assert len(signins) == 1 and "namespace" in signins[0][1]
            assert ("authenticate", root_token) in events
    finally:
        backend.reset_connection()
        _clear_auth_caches(url=url, username="usr", password="pwd")


def _bootstrap(rt: BucketOWSRuntime) -> Any:
    return rt.auth.bootstrap_superadmin(
        username="cr37r03",
        full_name="Operador CR37-03",
        password="FraseCR37Rem03Segura2026!",
    )


def _login(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "cr37r03", "password": "FraseCR37Rem03Segura2026!"},
    )
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


@pytest.mark.parametrize("state", ["absent"])
def test_cr37_03_http_upload_absent_reports_reservation_reconciliation_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    rt = _runtime(tmp_path, monkeypatch, "absent_upload")
    sup = _bootstrap(rt)
    lib = rt.library.create_library(
        actor_id=sup.id, name="Lib CR37-03 Absent", kind=LibraryKind.PRIVATE
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client)

    def _raise_absent(**_kwargs: Any) -> Any:
        raise UploadPersistenceIndeterminateError(
            "Persistência não confirmou documento/versão.",
            document_id="document:absentdoc",
            version_id="document_version:absentver",
            file_object_id="file_object:reservado",
            document_state=state,
            persisted_confirmed=False,
            recovery_command="python -m open_notebook.cli.maintenance resume-upload --document-id document:absentdoc",
        )

    monkeypatch.setattr(rt.library, "upload_document", _raise_absent)
    resp = client.post(
        "/api/v1/documents/upload",
        data={"library_id": lib.id, "title": "Ausente"},
        files={"file": ("ausente.txt", b"bytes ausentes", "text/plain")},
        headers=headers,
    )
    assert resp.status_code == 503, resp.text
    body = resp.json()
    assert body["document_state"] == "absent"
    assert body["recovery_required"] is False
    assert body["persisted_confirmed"] is False
    assert body["file_object_id"] == "file_object:reservado"
    assert body["reservation_reconciliation_required"] is True
    assert body["reservation_reconciliation"]["required"] is True
    assert body["reservation_reconciliation"]["file_object_id"] == "file_object:reservado"
    assert "recovery_command" not in body
    assert "recovery_command" not in body["operation"]
    assert "resume-upload" not in json.dumps(body)


@pytest.mark.parametrize("state", ["present", "unknown"])
def test_cr37_03_http_upload_present_unknown_keep_recovery_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    rt = _runtime(tmp_path, monkeypatch, f"state_{state}")
    sup = _bootstrap(rt)
    lib = rt.library.create_library(
        actor_id=sup.id, name=f"Lib CR37-03 {state}", kind=LibraryKind.PRIVATE
    )
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client)

    def _raise_state(**_kwargs: Any) -> Any:
        raise UploadPersistenceIndeterminateError(
            "Resultado indeterminado da persistência.",
            document_id="document:doc123",
            version_id="document_version:ver123",
            file_object_id="file_object:f123",
            document_state=state,
            persisted_confirmed=(state == "present"),
            recovery_command="python -m open_notebook.cli.maintenance resume-upload --document-id document:doc123",
        )

    monkeypatch.setattr(rt.library, "upload_document", _raise_state)
    resp = client.post(
        "/api/v1/documents/upload",
        data={"library_id": lib.id, "title": f"Estado {state}"},
        files={"file": ("estado.txt", b"bytes estado", "text/plain")},
        headers=headers,
    )
    assert resp.status_code == 503, resp.text
    body = resp.json()
    assert body["document_state"] == state
    assert body["recovery_required"] is True
    assert "resume-upload" in body["recovery_command"]
    assert "resume-upload" in body["operation"]["recovery_command"]
    assert "reservation_reconciliation_required" not in body
    assert "Retry-After" not in resp.headers
    if state == "unknown":
        assert "Não reenvie" in body["detail"]


def test_cr37_03_cli_build_operator_auth_uses_provider_files_and_previous_key_mfa(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import pyotp

    old_secret = "segredo-mestre-antigo-0123456789abcdef"
    new_secret = "segredo-mestre-novo-0123456789abcdef"
    session_secret = "sessao-cli-provider-0123456789abcdef"
    totp_raw = pyotp.random_base32()
    old_token = SecretCipher(
        KeyRing.from_master_secret(old_secret, active_key_id="k1")
    ).encrypt(totp_raw, context="totp:operator")
    prev_json = json.dumps({"k1": old_secret})
    enc_file = tmp_path / "enc_key"
    session_file = tmp_path / "session_secret"
    prev_file = tmp_path / "prev_keys"
    enc_file.write_text(new_secret + "\n", encoding="utf-8")
    session_file.write_text(session_secret + "\n", encoding="utf-8")
    prev_file.write_text(prev_json + "\n", encoding="utf-8")

    monkeypatch.setenv("SECRET_PROVIDER", "environment")
    key_id_file = tmp_path / "key_id"
    key_id_file.write_text("k2\n", encoding="utf-8")
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID_FILE", str(key_id_file))
    monkeypatch.delenv("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID", raising=False)
    monkeypatch.setenv("OPEN_NOTEBOOK_ENCRYPTION_KEY_FILE", str(enc_file))
    monkeypatch.setenv("SESSION_SECRET_FILE", str(session_file))
    monkeypatch.setenv("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS_FILE", str(prev_file))
    monkeypatch.delenv("OPEN_NOTEBOOK_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("SESSION_SECRET", raising=False)
    monkeypatch.delenv("OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS", raising=False)

    auth = cli_maint._build_operator_auth(None)  # type: ignore[arg-type]
    assert auth.cipher.keyring.active_key_id == "k2"
    assert set(auth.cipher.keyring.keys) == {"k1", "k2"}
    assert auth.session_pepper == session_secret
    assert auth.cipher.decrypt(old_token, context="totp:operator") == totp_raw
    fake_user = SimpleNamespace(
        username="operator", totp_secret_encrypted=old_token, mfa_enabled=True
    )
    assert auth.totp.verify_code(fake_user, pyotp.TOTP(totp_raw).now()) is True
    runtime = _runtime(tmp_path, monkeypatch, "key_interop")
    runtime_token = runtime.cipher.encrypt(totp_raw, context="totp:operator")
    fake_user.totp_secret_encrypted = runtime_token
    assert runtime.keyring.active_key_id == auth.cipher.keyring.active_key_id == "k2"
    assert auth.totp.verify_code(fake_user, pyotp.TOTP(totp_raw).now()) is True


    # OpenBao/outro provedor: a CLI consome exclusivamente get_secret_provider().
    requested: list[str] = []

    class _FakeProvider:
        def get_secret(self, name: str, default: Any = None) -> Any:
            requested.append(name)
            return {
                "OPEN_NOTEBOOK_ENCRYPTION_KEY": old_secret,
                "SESSION_SECRET": session_secret,
                "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS": None,
                "OPEN_NOTEBOOK_ENCRYPTION_KEY_ID": "k1",
            }.get(name, default)

    from open_notebook.security import secrets as secrets_mod

    monkeypatch.setattr(secrets_mod, "get_secret_provider", lambda: _FakeProvider())
    monkeypatch.delenv("OPEN_NOTEBOOK_ENCRYPTION_KEY_ID", raising=False)
    auth_provider = cli_maint._build_operator_auth(None)  # type: ignore[arg-type]
    assert "OPEN_NOTEBOOK_ENCRYPTION_KEY" in requested
    assert "SESSION_SECRET" in requested
    assert "OPEN_NOTEBOOK_PREVIOUS_ENCRYPTION_KEYS" in requested
    assert auth_provider.cipher.keyring.active_key_id == "k1"
    assert auth_provider.session_pepper == session_secret


def test_cr37_03_docs_distinguish_historical_verdict_and_update_runbooks() -> None:
    root = Path(__file__).resolve().parents[2]
    report = (root / "docs" / "audits" / "RELEASE-STABILIZATION.md").read_text(
        encoding="utf-8"
    )
    new_report = (root / "docs" / "audits" / "CR37-REMEDIATION-03.md").read_text(
        encoding="utf-8"
    )
    runbook = (root / "docs" / "RUNBOOK-UPDATE.md").read_text(encoding="utf-8")
    backup = (root / "docs" / "BACKUP-RESTORE.md").read_text(encoding="utf-8")

    assert "Veredito vigente" in report
    assert "CR37-REMEDIATION-03: BLOCKED" in report
    assert "Veredito histórico" in report
    assert "Recomendação histórica" in report
    assert "**Recomendação:** **PASS**" not in report
    assert "CR37-REMEDIATION-03: BLOCKED" in new_report
    assert "CR37-B01" in new_report and "CR37-B12" in new_report

    for doc in (runbook, backup):
        assert "recover-restored-upload" in doc
        assert "attempts >= max_attempts" in doc
        assert "Atualize `operation_revision` antes de cada recuperação" in doc
        assert "isolamento" in doc.lower()


def test_cr37_03_cli_credential_precedence_ambiguity_and_no_secret_logging(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _FakeUser:
        id = "user:real_op"
        username = "real_op"

    class _FakeSvc:
        id = "service_account:svc1"
        scopes = {"documents.reprocess"}

    class _FakeTok:
        scopes = {"documents.reprocess"}

    class _FakeSession:
        id = "user_session:s1"

    calls: list[tuple[str, str]] = []
    secrets_to_hide = {
        "btk_herdado_segredo_unico",
        "sess_explicita_segredo_unico",
        "SenhaExplicitaSegredoUnico!",
        "btk_explicito_segredo_unico",
    }

    class _FakeAuth:
        def authenticate_api_token(self, token: str) -> tuple[Any, Any]:
            calls.append(("api", token))
            if token.startswith("btk_herdado"):
                raise PermissionError("Token de API inválido ou revogado.")
            assert token == "btk_explicito_segredo_unico"
            return _FakeSvc(), _FakeTok()

        def authenticate_session(self, token: str) -> tuple[Any, Any]:
            calls.append(("session", token))
            assert token == "sess_explicita_segredo_unico"
            return _FakeUser(), _FakeSession()

        def login_local(self, **_kwargs: Any) -> tuple[Any, str, Any]:
            calls.append(("password", str(_kwargs.get("username"))))
            assert _kwargs["username"] == "real_op"
            assert _kwargs["password"] == "SenhaExplicitaSegredoUnico!"
            return _FakeUser(), "raw", _FakeSession()

        def revoke_session_by_id(self, *_args: Any, **_kwargs: Any) -> bool:
            return True

    monkeypatch.setattr(cli_maint, "_build_operator_auth", lambda _b: _FakeAuth())
    monkeypatch.setenv("BUCKETOWS_OPERATOR_API_TOKEN", "btk_herdado_segredo_unico")
    monkeypatch.delenv("BUCKETOWS_OPERATOR_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("BUCKETOWS_OPERATOR_PASSWORD", raising=False)

    def _stdin(value: str) -> None:
        monkeypatch.setattr("sys.stdin", io.StringIO(value))

    def _args(**overrides: Any) -> SimpleNamespace:
        base = {
            "api_token": None,
            "session_token": None,
            "api_token_stdin": False,
            "session_token_stdin": False,
            "actor_id": None,
            "username": None,
            "password_stdin": False,
            "totp_code": None,
        }
        base.update(overrides)
        return SimpleNamespace(**base)

    # 1. Credencial explícita por stdin vence token herdado do ambiente.
    _stdin("sess_explicita_segredo_unico\n")
    _auth, actor_id, _scopes, _tmp = cli_maint._authenticate_cli_operator(
        object(), _args(session_token_stdin=True)
    )
    assert actor_id == "user:real_op"
    assert calls == [("session", "sess_explicita_segredo_unico")]

    calls.clear()
    _stdin("SenhaExplicitaSegredoUnico!\n")
    _auth, actor_id, _scopes, _tmp = cli_maint._authenticate_cli_operator(
        object(),
        _args(username="real_op", password_stdin=True),
    )
    assert actor_id == "user:real_op"
    assert calls == [("password", "real_op")]

    # 2. Combinações explícitas ambíguas são recusadas sem chamar autenticação
    # nem consumir stdin.
    calls.clear()
    with pytest.raises(PermissionError, match="ambígua") as exc_amb1:
        cli_maint._authenticate_cli_operator(
            object(),
            _args(api_token_stdin=True, session_token_stdin=True),
        )
    assert calls == []
    with pytest.raises(PermissionError, match="ambígua") as exc_amb2:
        cli_maint._authenticate_cli_operator(
            object(),
            _args(api_token_stdin=True, username="real_op"),
        )
    assert calls == []
    for secret in ("btk_explicito_segredo_unico", "sess_explicita_segredo_unico"):
        assert secret not in str(exc_amb1.value)
        assert secret not in str(exc_amb2.value)

    # 3. Ambiente com múltiplas modalidades é ambíguo; modalidade explícita vence.
    monkeypatch.setenv(
        "BUCKETOWS_OPERATOR_SESSION_TOKEN", "sess_explicita_segredo_unico"
    )
    with pytest.raises(PermissionError, match="ambiente") as exc_env:
        cli_maint._authenticate_cli_operator(object(), _args())
    for secret in (
        "btk_herdado_segredo_unico",
        "sess_explicita_segredo_unico",
    ):
        assert secret not in str(exc_env.value)
    monkeypatch.setenv("BUCKETOWS_OPERATOR_PASSWORD", "SenhaExplicitaSegredoUnico!")
    calls.clear()
    _stdin("btk_explicito_segredo_unico\n")
    _auth, actor_id, scopes, _tmp = cli_maint._authenticate_cli_operator(
        object(),
        _args(api_token_stdin=True),
    )
    assert actor_id == "service_account:svc1"
    assert scopes == {"documents.reprocess"}
    assert calls == [("api", "btk_explicito_segredo_unico")]

    # 4. Impersonação continua recusada sem vazar token.
    calls.clear()
    _stdin("btk_explicito_segredo_unico\n")
    with pytest.raises(PermissionError, match="Impersonação") as exc_imp:
        cli_maint._authenticate_cli_operator(
            object(),
            _args(
                api_token_stdin=True,
                actor_id="service_account:outro",
            ),
        )
    assert "btk_explicito_segredo_unico" not in str(exc_imp.value)

    # 5. Token vazio no stdin falha fechado; prompt interativo não ecoa.
    calls.clear()
    _stdin("\n")
    with pytest.raises(PermissionError, match="vazio") as exc_empty:
        cli_maint._authenticate_cli_operator(object(), _args(api_token_stdin=True))
    assert calls == []
    assert "btk_explicito_segredo_unico" not in str(exc_empty.value)

    class _TtyStdin:
        def isatty(self) -> bool:
            return True

        def readline(self) -> str:
            raise AssertionError("TTY não deve ler credencial com eco")

    prompts: list[str] = []

    def _hidden_prompt(prompt: str) -> str:
        prompts.append(prompt)
        return "btk_explicito_segredo_unico"

    calls.clear()
    with monkeypatch.context() as tty:
        tty.setattr("sys.stdin", _TtyStdin())
        tty.setattr(cli_maint.getpass, "getpass", _hidden_prompt)
        _auth, actor_id, _scopes, _tmp = cli_maint._authenticate_cli_operator(
            object(), _args(api_token_stdin=True)
        )
    assert actor_id == "service_account:svc1"
    assert calls == [("api", "btk_explicito_segredo_unico")]
    assert prompts and "sem eco" in prompts[0]

    # 6. As antigas opções de token em argumentos são recusadas sem autenticação
    # e sem refletir o segredo em mensagens.
    calls.clear()
    for attrs, secret in (
        ({"api_token": "btk_explicito_segredo_unico"}, "btk_explicito_segredo_unico"),
        (
            {"session_token": "sess_explicita_segredo_unico"},
            "sess_explicita_segredo_unico",
        ),
    ):
        with pytest.raises(PermissionError, match="removidas") as exc_legacy:
            cli_maint._authenticate_cli_operator(object(), SimpleNamespace(**attrs))
        assert secret not in str(exc_legacy.value)
    assert calls == []
    captured = capsys.readouterr()
    joined = captured.out + captured.err
    for secret in secrets_to_hide:
        assert secret not in joined


def test_cr37_03_cli_rejects_token_arguments_without_echoing_secrets(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    backend_calls: list[bool] = []
    monkeypatch.setattr(
        cli_maint, "_backend", lambda: backend_calls.append(True) or object()
    )
    base_args = [
        "recover-restored-upload",
        "--document-id",
        "document:doc",
        "--library-id",
        "library:lib",
        "--expected-epoch",
        "1",
        "--expected-operation-revision",
        "1",
    ]
    def _expect_exit_2(args: list[str]) -> None:
        try:
            rc = cli_maint.main(args)
        except SystemExit as exc:
            assert exc.code == 2
        else:
            assert rc == 2

    for flag, secret in (
        ("--api-token", "btk_argumento_segredo_unico"),
        ("--session-token", "sess_argumento_segredo_unico"),
        ("--api-t", "btk_abreviado_segredo_unico"),
        ("--session-t", "sess_abreviado_segredo_unico"),
        ("--apitoken", "btk_nome_desconhecido_segredo_unico"),
        ("--sessiontoken", "sess_nome_desconhecido_segredo_unico"),
    ):
        for tail in ([flag, secret], [f"{flag}={secret}"]):
            _expect_exit_2(base_args + tail)
            captured = capsys.readouterr()
            joined = captured.out + captured.err
            assert secret not in joined
            assert captured.err.startswith("{\"error\":")
    assert backend_calls == []


def test_cr37_03_cli_parser_rejects_abbreviations_without_echoing_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    backend_calls: list[bool] = []
    monkeypatch.setattr(
        cli_maint, "_backend", lambda: backend_calls.append(True) or object()
    )
    base_args = [
        "recover-restored-upload",
        "--document-id",
        "document:doc",
        "--library-id",
        "library:lib",
        "--expected-epoch",
        "1",
        "--expected-operation-revision",
        "1",
    ]
    for tail, secret in (
        (
            ["--api-t=btk_tolerante_segredo_nao_ecoar"],
            "btk_tolerante_segredo_nao_ecoar",
        ),
        (
            ["--session-t", "sess_tolerante_segredo_nao_ecoar"],
            "sess_tolerante_segredo_nao_ecoar",
        ),
        (
            ["--apitoken=btk_desconhecido_segredo_nao_ecoar"],
            "btk_desconhecido_segredo_nao_ecoar",
        ),
        (
            ["--document-i=document:segredo_nao_ecoar"],
            "document:segredo_nao_ecoar",
        ),
    ):
        with pytest.raises(SystemExit) as exc_invalid:
            cli_maint.main(base_args + tail)
        assert exc_invalid.value.code == 2
        captured = capsys.readouterr()
        joined = captured.out + captured.err
        assert secret not in joined
        assert "Argumentos inválidos" in captured.err
        assert "usage:" not in joined
    assert backend_calls == []


def test_cr37_03_cli_help_offers_only_stdin_token_options(
    capsys: pytest.CaptureFixture[str],
) -> None:
    import re

    with pytest.raises(SystemExit) as exc_help:
        cli_maint.main(["recover-restored-upload", "--help"])
    assert exc_help.value.code == 0
    help_text = capsys.readouterr().out
    assert "--api-token-stdin" in help_text
    assert "--session-token-stdin" in help_text
    assert re.search(r"--api-token(?!-stdin)", help_text) is None
    assert re.search(r"--session-token(?!-stdin)", help_text) is None

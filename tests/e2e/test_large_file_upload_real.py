"""Testes reais (sem mocks) para uploads grandes de até 2000 MiB.

Ativados explicitamente em ambiente isolado de desenvolvimento:

- `BUCKETOWS_RUN_LARGE_FILE_TESTS=1` executa os limites reais em disco
  (500..2560 MiB) contra o pipeline de streaming/SHA-256 da quarentena.
- `BUCKETOWS_RUN_LARGE_UPLOAD_STACK=1` executa uploads reais através do
  proxy Next.js/FastAPI da stack isolada (EICAR, interrupção, concorrência e
  limites HTTP). Configure `LARGE_UPLOAD_WEB_URL` e `LARGE_UPLOAD_SIZES_MB`.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import socket
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlencode, urlparse

import httpx
import pytest

from open_notebook.upload_limits import (
    MAX_MAX_UPLOAD_SIZE_MB,
    get_max_upload_size_bytes,
)
from open_notebook.vault.storage import (
    UploadLimitExceededError,
    VaultStorage,
)

MIB = 1024 * 1024
ACCEPTED_SIZES_MB = (500, 1000, 1500, 1900, 1999, 2000)
REJECTED_SIZES_MB = (2001, 2048, 2560)
WEB_URL = os.environ.get("LARGE_UPLOAD_WEB_URL", "http://127.0.0.1:23000")


def _large_test_enabled() -> bool:
    if os.environ.get("BUCKETOWS_RUN_LARGE_FILE_TESTS") != "1":
        pytest.skip("Defina BUCKETOWS_RUN_LARGE_FILE_TESTS=1 para testes reais de arquivos grandes.")
    return True


def _stack_test_enabled() -> bool:
    if os.environ.get("BUCKETOWS_RUN_LARGE_UPLOAD_STACK") != "1":
        pytest.skip("Defina BUCKETOWS_RUN_LARGE_UPLOAD_STACK=1 com stack isolada ativa.")
    return True


def _create_real_file(path: Path, size_bytes: int) -> None:
    """Cria arquivo real de tamanho exato com cabeçalho MP4 válido e preenchimento esparso."""
    header = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
    with open(path, "wb") as fh:
        fh.write(header)
        fh.truncate(size_bytes)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


@pytest.mark.skipif(
    os.environ.get("BUCKETOWS_RUN_LARGE_FILE_TESTS") != "1",
    reason="Teste real de arquivos grandes em disco requer BUCKETOWS_RUN_LARGE_FILE_TESTS=1.",
)
def test_real_sparse_files_exact_boundaries_and_sha_through_quarantine(tmp_path: Path):
    _large_test_enabled()
    assert get_max_upload_size_bytes() == MAX_MAX_UPLOAD_SIZE_MB * MIB
    storage = VaultStorage(tmp_path / "vault")
    max_bytes = MAX_MAX_UPLOAD_SIZE_MB * MIB

    for mb in ACCEPTED_SIZES_MB:
        size = mb * MIB
        path = tmp_path / f"real-{mb}MiB.mp4"
        _create_real_file(path, size)
        expected_sha = _sha256_file(path)
        try:
            async def _run():
                fh = open(path, "rb")

                async def _read(chunk_size: int) -> bytes:
                    return fh.read(chunk_size)

                try:
                    return await storage.write_quarantine_from_stream(
                        _read,
                        max_bytes=max_bytes,
                        expected_size=size,
                    )
                finally:
                    fh.close()

            import asyncio

            q_path, sha, written = asyncio.run(_run())
            try:
                assert written == size
                assert sha == expected_sha
                assert q_path.stat().st_size == size
            finally:
                q_path.unlink(missing_ok=True)
        finally:
            path.unlink(missing_ok=True)

    for mb in REJECTED_SIZES_MB:
        path = tmp_path / f"over-{mb}MiB.mp4"
        _create_real_file(path, mb * MIB)
        try:
            import asyncio

            async def _run_reject():
                fh = open(path, "rb")

                async def _read(chunk_size: int) -> bytes:
                    return fh.read(chunk_size)

                try:
                    return await storage.write_quarantine_from_stream(
                        _read,
                        max_bytes=max_bytes,
                        expected_size=mb * MIB,
                    )
                finally:
                    fh.close()

            with pytest.raises(UploadLimitExceededError):
                asyncio.run(_run_reject())
            assert list(storage.subdir("quarantine").glob("*.part")) == []
        finally:
            path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Stack isolada: proxy Next.js real -> FastAPI -> quarentena/ClamAV
# ---------------------------------------------------------------------------


def _stack_client() -> tuple[httpx.Client, str, str]:
    base = WEB_URL.rstrip("/")
    client = httpx.Client(base_url=base, timeout=120.0)
    bootstrap_token = os.environ.get("LARGE_UPLOAD_BOOTSTRAP_TOKEN", "e2e-bootstrap-token-secure-2026")
    username = os.environ.get("LARGE_UPLOAD_ADMIN_USER", "super.upload.grande")
    password = os.environ.get("LARGE_UPLOAD_ADMIN_PASS", "FraseUploadGrandeSegura2026!")
    status = client.get("/api/v1/auth/status").json()
    if status.get("bootstrap_required"):
        boot = client.post(
            "/api/v1/auth/bootstrap",
            json={
                "username": username,
                "full_name": "Admin Upload Grande",
                "password": password,
                "bootstrap_token": bootstrap_token,
            },
        )
        assert boot.status_code in (200, 201), boot.text
    login = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    if login.status_code != 200:
        # fallback para credenciais de bootstrap de outro teste anterior
        username = os.environ.get("LARGE_UPLOAD_ADMIN_USER_FALLBACK", "super.persistencia")
        password = os.environ.get("LARGE_UPLOAD_ADMIN_PASS_FALLBACK", "frase-secreta-super-persistencia-2026")
        login = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    csrf = login.json().get("csrf_token") or client.cookies.get("bucketows_csrf") or ""
    lib_resp = client.post(
        "/api/v1/libraries",
        json={"name": f"Upload Grande {uuid.uuid4().hex[:8]}", "kind": "private"},
        headers={"X-CSRF-Token": csrf},
    )
    assert lib_resp.status_code == 201, lib_resp.text
    return client, lib_resp.json()["id"], csrf


def _cookie_header(client: httpx.Client) -> str:
    return "; ".join(f"{k}={v}" for k, v in client.cookies.items())


def _stream_upload_via_frontend_proxy(
    *,
    file_path: Path,
    size_bytes: int,
    library_id: str,
    filename: str,
    cookie_header: str,
    csrf: str,
    send_limit: int | None = None,
) -> tuple[int, dict]:
    parsed = urlparse(WEB_URL)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    query = urlencode({"library_id": library_id, "filename": filename})
    conn = http.client.HTTPConnection(host, port, timeout=3600)
    headers = {
        "Host": parsed.netloc,
        "Content-Type": "application/octet-stream",
        "Content-Length": str(size_bytes),
        "Cookie": cookie_header,
        "X-CSRF-Token": csrf,
        "Origin": f"{parsed.scheme}://{parsed.netloc}",
        "Accept": "application/json",
    }
    conn.putrequest("POST", f"/api/v1/documents/upload?{query}")
    for key, value in headers.items():
        conn.putheader(key, value)
    conn.endheaders()
    remaining = size_bytes if send_limit is None else min(size_bytes, send_limit)
    try:
        with open(file_path, "rb") as fh:
            while remaining > 0:
                chunk = fh.read(min(MIB, remaining))
                if not chunk:
                    break
                try:
                    conn.send(chunk)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    break
                remaining -= len(chunk)
        response = conn.getresponse()
        payload = response.read()
        try:
            return response.status, httpx.Response(response.status, content=payload).json()
        except Exception:
            return response.status, {"raw": payload.decode("utf-8", errors="replace")}
    finally:
        conn.close()


@pytest.mark.skipif(
    os.environ.get("BUCKETOWS_RUN_LARGE_UPLOAD_STACK") != "1",
    reason="Teste real pela stack/proxy requer BUCKETOWS_RUN_LARGE_UPLOAD_STACK=1.",
)
def test_real_stack_proxy_boundaries_eicar_interruption_and_concurrency(tmp_path: Path):
    _stack_test_enabled()
    try:
        with socket.create_connection((urlparse(WEB_URL).hostname or "127.0.0.1", urlparse(WEB_URL).port or 80), timeout=2):
            pass
    except OSError as exc:
        pytest.fail(f"Stack isolada não acessível em {WEB_URL}: {exc}")

    client, library_id, csrf = _stack_client()
    cookie_header = _cookie_header(client)
    sizes_env = os.environ.get(
        "LARGE_UPLOAD_SIZES_MB",
        ",".join(str(v) for v in (*ACCEPTED_SIZES_MB, *REJECTED_SIZES_MB)),
    )
    sizes = [int(token.strip()) for token in sizes_env.split(",") if token.strip()]
    docs_before = len(client.get("/api/v1/documents", params={"library_id": library_id}).json())

    for mb in sizes:
        path = tmp_path / f"stack-{mb}MiB.mp4"
        size = mb * MIB
        _create_real_file(path, size)
        try:
            status, body = _stream_upload_via_frontend_proxy(
                file_path=path,
                size_bytes=size,
                library_id=library_id,
                filename=f"real-{mb}MiB.mp4",
                cookie_header=cookie_header,
                csrf=csrf,
                send_limit=0 if mb > MAX_MAX_UPLOAD_SIZE_MB else None,
            )
            if mb <= MAX_MAX_UPLOAD_SIZE_MB:
                assert status == 201, (mb, status, body)
                assert body["quarantine"]["status"] == "approved"
                assert body["upload"]["bytes"] == size
                assert body["upload"]["sha256"] == _sha256_file(path)
                doc_id = body["document"]["id"]
                client.delete(
                    f"/api/v1/documents/{doc_id}/purge",
                    params={"confirmed": "true"},
                    headers={"X-CSRF-Token": csrf},
                )
            else:
                assert status == 413, (mb, status, body)
        finally:
            path.unlink(missing_ok=True)

    docs_after_sizes = len(client.get("/api/v1/documents", params={"library_id": library_id}).json())
    assert docs_after_sizes == docs_before

    eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".encode("ascii")
    eicar_path = tmp_path / "eicar.txt"
    eicar_path.write_bytes(eicar)
    status, body = _stream_upload_via_frontend_proxy(
        file_path=eicar_path,
        size_bytes=len(eicar),
        library_id=library_id,
        filename="eicar.txt",
        cookie_header=cookie_header,
        csrf=csrf,
    )
    assert status == 201, (status, body)
    assert body["quarantine"]["status"] == "suspicious"
    assert body["document"]["status"] == "quarantined"
    assert body["job"] is None
    eicar_doc_id = body["document"]["id"]
    assert client.get(f"/api/v1/documents/{eicar_doc_id}/download").status_code == 403

    # Interrupção: anuncia Content-Length grande, envia apenas 1 MiB e fecha sem criar documento/job.
    partial_path = tmp_path / "partial.mp4"
    _create_real_file(partial_path, 4 * MIB)
    docs_before_partial = len(client.get("/api/v1/documents", params={"library_id": library_id}).json())
    parsed = urlparse(WEB_URL)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=10)
    query = urlencode({"library_id": library_id, "filename": "partial.mp4"})
    conn.putrequest("POST", f"/api/v1/documents/upload?{query}")
    for key, value in {
        "Host": parsed.netloc,
        "Content-Type": "application/octet-stream",
        "Content-Length": str(4 * MIB),
        "Cookie": cookie_header,
        "X-CSRF-Token": csrf,
        "Origin": f"{parsed.scheme}://{parsed.netloc}",
    }.items():
        conn.putheader(key, value)
    conn.endheaders()
    conn.send(partial_path.read_bytes()[: 256 * 1024])
    conn.close()
    time.sleep(1.5)
    docs_after_partial = len(client.get("/api/v1/documents", params={"library_id": library_id}).json())
    assert docs_after_partial == docs_before_partial

    # Uploads concorrentes pequenos: sucesso ou 429 explícito, nunca 5xx nem documento incompleto.
    small_paths = []
    for idx in range(3):
        path = tmp_path / f"concurrent-{idx}.mp4"
        _create_real_file(path, 64 * 1024)
        small_paths.append(path)
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(
            pool.map(
                lambda item: _stream_upload_via_frontend_proxy(
                    file_path=item[1],
                    size_bytes=64 * 1024,
                    library_id=library_id,
                    filename=f"concurrent-{item[0]}.mp4",
                    cookie_header=cookie_header,
                    csrf=csrf,
                ),
                enumerate(small_paths),
            )
        )
    statuses = [status for status, _ in results]
    assert all(status in (201, 429) for status in statuses), statuses
    for status, body in results:
        if status == 201:
            assert body["quarantine"]["status"] == "approved"
            assert body["job"] is not None
            client.delete(
                f"/api/v1/documents/{body['document']['id']}/purge",
                params={"confirmed": "true"},
                headers={"X-CSRF-Token": csrf},
            )
    client.delete(
        f"/api/v1/documents/{eicar_doc_id}",
        headers={"X-CSRF-Token": csrf},
    )
    client.close()

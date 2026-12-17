"""Regressões de segurança e integridade para uploads de até 2000 MiB."""

from __future__ import annotations

import asyncio
import hashlib
import os
import socket
import threading
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.processing.extractors import extract_document
from open_notebook.transcriber.service import TranscriberService
from open_notebook.upload_limits import (
    CLAMAV_INTERNAL_MAX_FILE_BYTES,
    DEFAULT_MAX_UPLOAD_SIZE_MB,
    MAX_MAX_UPLOAD_SIZE_MB,
    MIN_MAX_UPLOAD_SIZE_MB,
    get_clamav_max_stream_bytes,
    get_max_request_body_size_bytes,
    get_max_upload_size_bytes,
    get_max_upload_size_mb,
)
from open_notebook.vault.library import LibraryKind
from open_notebook.vault.quarantine import (
    ClamAVClient,
    ClamAVScanError,
    QuarantinePipeline,
    QuarantineStatus,
)
from open_notebook.vault.storage import (
    StorageQuotaError,
    UploadIncompleteError,
    UploadLimitExceededError,
    VaultStorage,
)


def _make_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, clamav_required: bool = False) -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    rt.quarantine = QuarantinePipeline(clamav_required=clamav_required)
    rt.library.quarantine = rt.quarantine
    return rt


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


def test_compose_schema_and_clamav_upload_limits_are_synchronized():
    from scripts.setup.schema import load_variables_schema, validate_schema_sync
    from scripts.validate_compose import parse_strict_yaml

    repo = Path(__file__).resolve().parent.parent.parent
    assert validate_schema_sync(repo) == []
    schema = load_variables_schema(repo)
    max_spec = schema["variables"]["MAX_UPLOAD_SIZE_MB"]
    assert max_spec["default"] == "2000"
    assert max_spec["validation"]["min_int"] == 1
    assert max_spec["validation"]["max_int"] == 2000
    assert "bucketows-web" in max_spec["consumers"]
    assert "bucketows-worker" in max_spec["consumers"]
    stream_spec = schema["variables"]["CLAMAV_MAX_STREAM_BYTES"]
    assert stream_spec["default"] == "2097152000"

    expected_clam = {
        "CLAMD_CONF_MaxFileSize=2097152000",
        "CLAMD_CONF_MaxScanSize=2097152000",
        "CLAMD_CONF_StreamMaxLength=2097152000",
        "CLAMD_CONF_AlertExceedsMax=yes",
        "CLAMD_CONF_TemporaryDirectory=/var/lib/clamav",
    }
    for rel in (
        "deploy/compose.production.yml",
        "deploy/compose.coolify.yml",
        "deploy/compose.coolify.cpu.yml",
        "deploy/compose.development.yml",
        "deploy/compose.e2e.yml",
    ):
        parsed = parse_strict_yaml(repo / rel)
        services = parsed["services"]
        clam_name = next(name for name in services if name.endswith("clamav") and "updater" not in name)
        clam_env = set(services[clam_name]["environment"])
        assert expected_clam <= clam_env, (rel, expected_clam - clam_env)
        if "bucketows-api" in services:
            api_env = set(services["bucketows-api"]["environment"])
            assert "MAX_UPLOAD_SIZE_MB=${MAX_UPLOAD_SIZE_MB:-2000}" in api_env
            assert "CLAMAV_MAX_STREAM_BYTES=${CLAMAV_MAX_STREAM_BYTES:-2097152000}" in api_env
            assert "TMPDIR=/data/vault/tmp" in api_env
        else:
            api_env = set(services["bucketows-e2e-api"]["environment"])
            assert "MAX_UPLOAD_SIZE_MB=${MAX_UPLOAD_SIZE_MB:-2000}" in api_env
            assert "TMPDIR=/data/vault/tmp" in api_env

    prod = parse_strict_yaml(repo / "deploy/compose.production.yml")
    web = prod["services"]["bucketows-web"]
    assert "MAX_UPLOAD_SIZE_MB=${MAX_UPLOAD_SIZE_MB:-2000}" in web["environment"]
    assert "MAX_UPLOAD_SIZE_MB=${MAX_UPLOAD_SIZE_MB:-2000}" in web["build"]["args"]
    api_volumes = " ".join(str(v) for v in prod["services"]["bucketows-api"]["volumes"])
    assert "/vault/tmp:/data/vault/tmp" in api_volumes
    assert "CLAMAV_REQUIRED=${CLAMAV_REQUIRED:-true}" in set(prod["services"]["bucketows-api"]["environment"])


def test_canonical_upload_limits_default_range_and_clamav_ceiling(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("MAX_UPLOAD_SIZE_MB", raising=False)
    monkeypatch.delenv("OPEN_NOTEBOOK_MAX_UPLOAD_SIZE_MB", raising=False)
    monkeypatch.delenv("CLAMAV_MAX_STREAM_BYTES", raising=False)
    assert MIN_MAX_UPLOAD_SIZE_MB == 1
    assert MAX_MAX_UPLOAD_SIZE_MB == 2000
    assert DEFAULT_MAX_UPLOAD_SIZE_MB == 2000
    assert get_max_upload_size_mb() == 2000
    assert get_max_upload_size_bytes() == 2000 * 1024 * 1024
    assert get_max_request_body_size_bytes() == 2000 * 1024 * 1024 + 4 * 1024 * 1024
    assert get_clamav_max_stream_bytes() == 2000 * 1024 * 1024
    assert get_clamav_max_stream_bytes() < CLAMAV_INTERNAL_MAX_FILE_BYTES

    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "2000")
    assert get_max_upload_size_bytes() == 2000 * 1024 * 1024
    for invalid in ("0", "0.5", "2001", "2048", "2560"):
        monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", invalid)
        assert get_max_upload_size_bytes() == 2000 * 1024 * 1024

    monkeypatch.setenv("CLAMAV_MAX_STREAM_BYTES", str(CLAMAV_INTERNAL_MAX_FILE_BYTES + 1))
    assert get_clamav_max_stream_bytes() == CLAMAV_INTERNAL_MAX_FILE_BYTES
    monkeypatch.setenv("CLAMAV_MAX_STREAM_BYTES", "0")
    assert get_clamav_max_stream_bytes() == 2000 * 1024 * 1024

    monkeypatch.delenv("MAX_UPLOAD_SIZE_MB", raising=False)
    assert QuarantinePipeline(clamav_required=False).max_upload_bytes == 2000 * 1024 * 1024
    assert ClamAVClient(timeout_seconds=12.0).timeout_seconds == 12.0


def test_streaming_quarantine_exact_limits_sha_cleanup_and_permissions(tmp_path: Path):
    storage = VaultStorage(tmp_path / "vault")
    max_bytes = 4096
    payload = b"a" * max_bytes
    digest = hashlib.sha256(payload).hexdigest()

    def reader_for(data: bytes, declared: int | None = None):
        chunks = [data[offset : offset + 1000] for offset in range(0, len(data), 1000)]

        async def _read(_size: int) -> bytes:
            return chunks.pop(0) if chunks else b""

        return _read

    async def _run():
        q_dir = storage.subdir("quarantine")
        path, sha, size = await storage.write_quarantine_from_stream(
            reader_for(payload),
            max_bytes=max_bytes,
            expected_size=max_bytes,
        )
        assert path.exists() and path.parent == q_dir
        assert sha == digest and size == max_bytes
        if os.name == "posix":
            assert (path.stat().st_mode & 0o777) == 0o640
        path.unlink()

        with pytest.raises(UploadLimitExceededError):
            await storage.write_quarantine_from_stream(
                reader_for(payload + b"x"),
                max_bytes=max_bytes,
                expected_size=None,
            )
        with pytest.raises(UploadIncompleteError):
            await storage.write_quarantine_from_stream(
                reader_for(payload[:-1]),
                max_bytes=max_bytes,
                expected_size=max_bytes,
            )
        with pytest.raises(UploadLimitExceededError):
            await storage.write_quarantine_from_stream(
                reader_for(b""),
                max_bytes=max_bytes,
                expected_size=max_bytes + 1,
            )
        assert list(q_dir.glob("*.part")) == []

    asyncio.run(_run())


def test_streaming_upload_disk_quota_and_cancel_cleanup(tmp_path: Path):
    storage = VaultStorage(tmp_path / "vault")
    q_dir = storage.subdir("quarantine")

    async def _reader():
        async def _read(_size: int) -> bytes:
            return b"x" * 1024

        return _read

    async def _run():
        storage.min_free_reserve_bytes = 10**18
        with pytest.raises(StorageQuotaError):
            await storage.write_quarantine_from_stream(
                await _reader(), max_bytes=1024 * 1024, expected_size=4096
            )
        assert list(q_dir.glob("*.part")) == []

        storage.min_free_reserve_bytes = 0
        calls = {"n": 0}

        async def _cancelled_reader(_size: int) -> bytes:
            calls["n"] += 1
            if calls["n"] == 1:
                return b"partial-data"
            raise asyncio.CancelledError()

        with pytest.raises(asyncio.CancelledError):
            await storage.write_quarantine_from_stream(
                _cancelled_reader, max_bytes=1024 * 1024, expected_size=8192
            )
        assert list(q_dir.glob("*.part")) == []

    asyncio.run(_run())


def test_clamav_timeout_is_fail_closed(tmp_path: Path):
    target = tmp_path / "timeout.txt"
    target.write_bytes(b"data")
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    accepted = []

    def serve():
        conn, _ = server.accept()
        accepted.append(conn)
        # não responde: cliente deve estourar timeout e nunca aprovar

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        client = ClamAVClient(host="127.0.0.1", port=port, timeout_seconds=0.2)
        with pytest.raises(ClamAVScanError, match="Tempo limite"):
            client.scan_file(target)
    finally:
        for conn in accepted:
            try:
                conn.close()
            except OSError:
                pass
        server.close()
        thread.join(timeout=2.0)


@pytest.mark.parametrize(
    ("response", "expected_clean"),
    [
        ("stream: OK", True),
        ("stream(1@2): OK", True),
        ("Eicar-Test-Signature FOUND", False),
        ("Heuristics.Limits.Exceeded.UNOFFICIAL FOUND", False),
    ],
)
def test_clamav_response_interpretation_fail_closed(response: str, expected_clean: bool):
    assert ClamAVClient._interpret_response(response) == (expected_clean, response)


@pytest.mark.parametrize(
    "response",
    [
        "",
        "ERROR",
        "INSTREAM size limit exceeded. ERROR",
        "stream: LIMIT EXCEEDED",
        "Heuristics.Limits.Exceeded",
    ],
)
def test_clamav_incomplete_or_limit_response_never_approved(response: str):
    with pytest.raises(ClamAVScanError):
        ClamAVClient._interpret_response(response)


def test_clamav_scan_file_rejects_over_stream_without_connecting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CLAMAV_MAX_STREAM_BYTES", "10")
    target = tmp_path / "big.txt"
    target.write_bytes(b"x" * 11)
    client = ClamAVClient(host="127.0.0.1", port=9, timeout_seconds=0.2)
    with pytest.raises(ClamAVScanError, match="excede"):
        client.scan_file(target)


def test_clamav_scan_file_streams_over_socket_and_rejects_infected(tmp_path: Path):
    target = tmp_path / "sample.txt"
    target.write_bytes(b"EICAR-like")

    for response, expected in ((b"stream: OK\0", True), (b"Eicar FOUND\0", False)):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        received = {"bytes": 0, "body_bytes": 0}

        def recv_exact(sock: socket.socket, expected: int) -> bytes:
            # Lê exatamente N bytes: nunca consome bytes do enquadramento seguinte
            # (evita deadlock quando header + chunks chegam coalescidos em um único TCP segment).
            buf = b""
            while len(buf) < expected:
                part = sock.recv(expected - len(buf))
                if not part:
                    break
                buf += part
            return buf

        def serve():
            conn, _ = server.accept()
            with conn:
                data = recv_exact(conn, 10)
                received["bytes"] = len(data)
                if data != b"zINSTREAM\x00":
                    return
                while True:
                    header = recv_exact(conn, 4)
                    if len(header) < 4:
                        break
                    size = int.from_bytes(header, "big")
                    if size == 0:
                        break
                    body = recv_exact(conn, size)
                    received["body_bytes"] += len(body)
                    if len(body) < size:
                        break
                conn.sendall(response)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            client = ClamAVClient(host="127.0.0.1", port=port, timeout_seconds=2.0)
            assert client.scan_file(target) == (expected, response.decode().strip("\x00"))
        finally:
            server.close()
            thread.join(timeout=2.0)
        assert received["bytes"] == len(b"zINSTREAM\x00")
        assert received["body_bytes"] == len(b"EICAR-like")


def test_incomplete_clamav_scan_is_not_approved_even_when_clamav_optional(tmp_path: Path):
    target = tmp_path / "note.txt"
    target.write_text("Conteúdo textual comum.", encoding="utf-8")

    class _IncompleteClamAV:
        def scan_file(self, _path: Path):
            raise ClamAVScanError("LIMIT EXCEEDED")

    pipeline = QuarantinePipeline(clamav=_IncompleteClamAV(), clamav_required=False, max_upload_bytes=1024 * 1024)
    verdict = pipeline.validate_and_scan(filename="note.txt", file_path=target)
    assert verdict.status == QuarantineStatus.AWAITING_ANALYSIS
    assert verdict.status != QuarantineStatus.APPROVED


def test_raw_streaming_upload_api_exact_limit_sha_no_job_on_rejection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "1")
    rt = _make_runtime(tmp_path, monkeypatch, clamav_required=False)
    super_u = rt.auth.bootstrap_superadmin(
        username="sup_upload", full_name="Sup Upload", password="FraseUploadSegura2026!"
    )
    lib = rt.library.create_library(actor_id=super_u.id, name="Uploads Grandes", kind=LibraryKind.PRIVATE)
    app = create_bucketows_app(runtime=rt)
    client = TestClient(app)
    headers = _login(client, "sup_upload", "FraseUploadSegura2026!")

    max_bytes = 1024 * 1024
    payload = b"z" * max_bytes
    sha = hashlib.sha256(payload).hexdigest()
    resp = client.post(
        f"/api/v1/documents/upload/stream?library_id={lib.id}&filename=grande.txt",
        content=payload,
        headers={**headers, "Content-Type": "application/octet-stream"},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["quarantine"]["status"] == "approved"
    assert body["upload"] == {"bytes": max_bytes, "sha256": sha}
    assert body["job"] is not None
    assert len(rt.library.documents) == 1
    assert len(rt.queue.jobs) == 1

    quarantine_dir = rt.storage.subdir("quarantine")
    files_before = sorted(p.name for p in quarantine_dir.iterdir())
    docs_before = len(rt.library.documents)
    jobs_before = len(rt.queue.jobs)
    too_big = client.post(
        f"/api/v1/documents/upload/stream?library_id={lib.id}&filename=grande-demais.txt",
        content=payload + b"x",
        headers={**headers, "Content-Type": "application/octet-stream"},
    )
    assert too_big.status_code == 413
    assert len(rt.library.documents) == docs_before
    assert len(rt.queue.jobs) == jobs_before
    assert sorted(p.name for p in quarantine_dir.iterdir()) == files_before

    invalid_format = client.post(
        f"/api/v1/documents/upload/stream?library_id={lib.id}&filename=malicioso.exe",
        content=b"MZ\x90\x00",
        headers={**headers, "Content-Type": "application/octet-stream"},
    )
    assert invalid_format.status_code == 422
    assert len(rt.library.documents) == docs_before
    assert len(rt.queue.jobs) == jobs_before
    assert sorted(p.name for p in quarantine_dir.iterdir()) == files_before


def test_large_extractors_stream_text_and_mobi_header_without_read_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    txt = tmp_path / "grande.txt"
    txt.write_text("Linha um\nLinha dois", encoding="utf-8")
    assert extract_document(txt, "txt")[0].content == "Linha um\nLinha dois"

    mobi = tmp_path / "livro.mobi"
    header = bytearray(96)
    header[60:68] = b"BOOKMOBI"
    header[76:78] = (0).to_bytes(2, "big")
    mobi.write_bytes(bytes(header) + b"tail" * 1024)
    called = {"read_bytes": False}
    original = Path.read_bytes

    def _forbidden_read_bytes(self):
        if self == mobi:
            called["read_bytes"] = True
        return original(self)

    monkeypatch.setattr(Path, "read_bytes", _forbidden_read_bytes)
    from open_notebook.processing.extractors import _check_mobi_drm

    _check_mobi_drm(mobi)
    assert called["read_bytes"] is False


def test_transcriber_uses_bounded_pcm_chunks_without_full_file_ram(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import wave

    svc = TranscriberService(model_size="tiny", local_files_only=True)
    monkeypatch.setenv("WHISPER_TRANSCRIBE_CHUNK_SECONDS", "15")

    def fake_extract(_media_path: Path, out_wav: Path) -> Path:
        with wave.open(str(out_wav), "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(16000)
            wf.writeframes(b"\x00\x00" * (16000 * 32))
        return out_wav

    calls: list[int] = []

    class FakeModel:
        def transcribe(self, source, **kwargs):
            assert isinstance(source, np.ndarray)
            assert kwargs.get("vad_filter") is True
            calls.append(len(source))
            # 15s @ 16k = 240k samples; 32s de áudio => 2 blocos + 2s
            def segments():
                yield SimpleNamespace(text=f" Bloco {len(calls)} ", start=0.5, end=1.25)

            return segments(), SimpleNamespace(language="pt")

    monkeypatch.setattr(svc, "extract_audio_wav", fake_extract)
    monkeypatch.setattr(svc, "_get_whisper_model", lambda: FakeModel())
    transcript = svc.transcribe_media(
        document_id="document:large",
        document_version_id="document_version:large",
        media_path=tmp_path / "audio.wav",
        persist=False,
    )
    assert len(calls) == 3
    assert calls[0] == 16000 * 15
    assert calls[-1] == 16000 * 2
    assert [seg.text for seg in transcript.segments] == ["Bloco 1", "Bloco 2", "Bloco 3"]
    assert transcript.segments[0].start_ms == 500
    assert transcript.segments[1].start_ms == 15500
    assert transcript.segments[2].start_ms == 30500

"""Regressões DEF-013/014/015: streaming com HTTP Range, preview e conteúdo extraído."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.bucketows_app import create_bucketows_app
from api.v1.runtime import BucketOWSRuntime
from open_notebook.rag.engine import IndexedChunk
from open_notebook.vault.library import LibraryKind
from open_notebook.vault.quarantine import QuarantinePipeline


def _runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> BucketOWSRuntime:
    monkeypatch.setenv("CLAMAV_REQUIRED", "false")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.delenv("SURREAL_URL", raising=False)
    rt = BucketOWSRuntime(storage_root=str(tmp_path / "vault"), persist=False)
    rt.quarantine = QuarantinePipeline(clamav_required=False)
    rt.library.quarantine = rt.quarantine
    return rt


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"X-CSRF-Token": resp.json()["csrf_token"]}


def _wav_bytes(payload_len: int = 1024) -> bytes:
    data = bytes((i % 251) for i in range(payload_len))
    header = b"RIFF" + (36 + payload_len).to_bytes(4, "little") + b"WAVE" + b"fmt " + (16).to_bytes(4, "little") + b"\x01\x00\x01\x00" + (16000).to_bytes(4, "little") + (32000).to_bytes(4, "little") + b"\x02\x00\x10\x00" + b"data" + payload_len.to_bytes(4, "little")
    return header + data


def _upload(client: TestClient, headers: dict[str, str], lib_id: str, filename: str, content: bytes):
    return client.post(
        f"/api/v1/documents/upload/stream?library_id={lib_id}&filename={filename}",
        content=content,
        headers={**headers, "Content-Type": "application/octet-stream"},
    )


def test_stream_endpoint_supports_http_range_and_security_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_stream", full_name="Sup Stream", password="FraseStreamingSegura2026!")
    lib = rt.library.create_library(actor_id=sup.id, name="Midia", kind=LibraryKind.PRIVATE)
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "sup_stream", "FraseStreamingSegura2026!")
    payload = _wav_bytes(4096)
    up = _upload(client, headers, lib.id, "audio.wav", payload)
    assert up.status_code == 201, up.text
    doc_id = up.json()["document"]["id"]

    # Sem Range: 200 com Accept-Ranges e tipo correto (sem executar conteúdo ativo)
    full = client.get(f"/api/v1/documents/{doc_id}/stream", headers=headers)
    assert full.status_code == 200
    assert full.headers.get("accept-ranges") == "bytes"
    assert full.headers.get("content-type", "").startswith("audio/wav")
    assert full.headers.get("x-content-type-options") == "nosniff"
    assert "sandbox" in full.headers.get("content-security-policy", "")
    assert full.content == payload

    # Range bytes=0-99
    r1 = client.get(f"/api/v1/documents/{doc_id}/stream", headers={**headers, "Range": "bytes=0-99"})
    assert r1.status_code == 206
    assert r1.headers.get("content-range") == f"bytes 0-99/{len(payload)}"
    assert r1.headers.get("content-length") == "100"
    assert r1.content == payload[:100]

    # Range aberto bytes=4000-
    r2 = client.get(f"/api/v1/documents/{doc_id}/stream", headers={**headers, "Range": "bytes=4000-"})
    assert r2.status_code == 206
    assert r2.content == payload[4000:]

    # Suffix bytes=-50
    r3 = client.get(f"/api/v1/documents/{doc_id}/stream", headers={**headers, "Range": "bytes=-50"})
    assert r3.status_code == 206
    assert r3.content == payload[-50:]

    # Range insatisfazível → 416
    r4 = client.get(f"/api/v1/documents/{doc_id}/stream", headers={**headers, "Range": "bytes=999999-"})
    assert r4.status_code == 416
    assert r4.headers.get("content-range") == f"bytes */{len(payload)}"

    # HEAD retorna metadados sem corpo
    head = client.head(f"/api/v1/documents/{doc_id}/stream", headers=headers)
    assert head.status_code == 200
    assert head.headers.get("content-length") == str(len(payload))
    assert head.content == b""

    # Arquivo não-mídia → 415 (não serve texto/HTML inline)
    txt = _upload(client, headers, lib.id, "nota.txt", b"conteudo de texto")
    assert txt.status_code == 201
    txt_id = txt.json()["document"]["id"]
    r5 = client.get(f"/api/v1/documents/{txt_id}/stream", headers=headers)
    assert r5.status_code == 415


def test_stream_requires_download_permission_and_returns_404_for_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_stream2", full_name="Sup Stream2", password="FraseStreamingSegura2!")
    lib = rt.library.create_library(actor_id=sup.id, name="Privada", kind=LibraryKind.PRIVATE)
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "sup_stream2", "FraseStreamingSegura2!")
    up = _upload(client, headers, lib.id, "audio.wav", _wav_bytes(512))
    doc_id = up.json()["document"]["id"]

    # Anônimo → 401
    anon = TestClient(create_bucketows_app(runtime=rt)).get(f"/api/v1/documents/{doc_id}/stream")
    assert anon.status_code == 401

    # Usuário sem permissão → 403
    rt.auth.create_user(username="sem_acesso", full_name="Sem Acesso", password="FraseSemAcessoSuperSegura2026!", actor_id=sup.id)
    other = TestClient(create_bucketows_app(runtime=rt))
    _login(other, "sem_acesso", "FraseSemAcessoSuperSegura2026!")
    denied = other.get(f"/api/v1/documents/{doc_id}/stream")
    assert denied.status_code == 403

    # Documento inexistente → 404
    missing = client.get("/api/v1/documents/document:nao-existe/stream", headers=headers)
    assert missing.status_code == 404


def test_preview_and_extracted_content_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    rt = _runtime(tmp_path, monkeypatch)
    sup = rt.auth.bootstrap_superadmin(username="sup_prev", full_name="Sup Prev", password="FrasePreviewSegura2026!")
    lib = rt.library.create_library(actor_id=sup.id, name="Docs", kind=LibraryKind.PRIVATE)
    client = TestClient(create_bucketows_app(runtime=rt))
    headers = _login(client, "sup_prev", "FrasePreviewSegura2026!")
    up = _upload(client, headers, lib.id, "nota.txt", b"Linha um\nLinha dois")
    assert up.status_code == 201
    doc_id = up.json()["document"]["id"]

    prev = client.get(f"/api/v1/documents/{doc_id}/preview", headers=headers)
    assert prev.status_code == 200
    pj = prev.json()
    assert pj["preview_kind"] == "extracted"
    assert pj["content_url"] == f"/api/v1/documents/{doc_id}/content"
    assert pj["stream_url"] is None

    # Antes de indexar: lista vazia, mas endpoint responde 200 com estrutura
    content_empty = client.get(f"/api/v1/documents/{doc_id}/content", headers=headers)
    assert content_empty.status_code == 200
    assert content_empty.json()["chunks"] == []

    # Indexa chunks via engine e verifica conteúdo extraído paginado
    rt.rag.index_chunks(
        doc_id,
        [
            IndexedChunk(
                document_id=doc_id,
                document_version_id="v1",
                library_id=lib.id,
                document_title="nota.txt",
                chunk_index=0,
                content="Primeiro bloco",
            ),
            IndexedChunk(
                document_id=doc_id,
                document_version_id="v1",
                library_id=lib.id,
                document_title="nota.txt",
                chunk_index=1,
                content="Segundo bloco",
            ),
        ],
    )
    content = client.get(f"/api/v1/documents/{doc_id}/content?limit=1&offset=1", headers=headers)
    assert content.status_code == 200
    cj = content.json()
    assert cj["total_chunks"] == 2
    assert len(cj["chunks"]) == 1
    assert cj["chunks"][0]["content"] == "Segundo bloco"
    assert "Segundo bloco" in cj["text"]

    # Usuário sem preview/read → 403
    rt.auth.create_user(username="sem_prev", full_name="Sem Prev", password="FraseSemPreviewSuperSegura2026!", actor_id=sup.id)
    other = TestClient(create_bucketows_app(runtime=rt))
    _login(other, "sem_prev", "FraseSemPreviewSuperSegura2026!")
    denied = other.get(f"/api/v1/documents/{doc_id}/content")
    assert denied.status_code == 403

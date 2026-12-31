"""Testes de fronteiras de segurança (`STAB-24`): XML defusedxml, SurrealQL allowlist, cleanup uploads e routers legados."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from open_notebook.exceptions import InvalidInputError
from open_notebook.processing.extractors import ExtractionError, extract_document


def test_stab24_xml_extractor_blocks_xxe_entity_expansion_malformed_and_oversized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. XML válido extrai texto normalmente
    valid_xml = tmp_path / "ok.xml"
    valid_xml.write_text("<doc><titulo>BucketOWS</titulo><item>Seguro</item></doc>", encoding="utf-8")
    segs = extract_document(valid_xml, "xml")
    assert len(segs) == 1
    assert "BucketOWS" in segs[0].content and "Seguro" in segs[0].content

    # 2. XXE (entidade externa) bloqueada sem vazar arquivos
    xxe_xml = tmp_path / "xxe.xml"
    xxe_xml.write_text(
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>\n'
        "<doc>&xxe;</doc>",
        encoding="utf-8",
    )
    with pytest.raises(ExtractionError, match="XML inválido ou bloqueado"):
        extract_document(xxe_xml, "xml")

    # 3. Billion Laughs (expansão quadrática/exponencial de entidades) bloqueada pelo defusedxml
    laughs_xml = tmp_path / "laughs.xml"
    laughs_xml.write_text(
        '<?xml version="1.0"?>\n'
        "<!DOCTYPE lolz [\n"
        '  <!ENTITY lol "lol">\n'
        '  <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;">\n'
        '  <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;">\n'
        "]>\n"
        "<doc>&lol2;</doc>",
        encoding="utf-8",
    )
    with pytest.raises(ExtractionError, match="XML inválido ou bloqueado"):
        extract_document(laughs_xml, "xml")

    # 4. XML malformado levanta ExtractionError controlado
    bad_xml = tmp_path / "malformed.xml"
    bad_xml.write_text("<doc><unclosed></doc>", encoding="utf-8")
    with pytest.raises(ExtractionError):
        extract_document(bad_xml, "xml")

    # 5. Arquivo XML acima do limite MAX_XML_EXTRACT_BYTES é rejeitado antes do parse
    big_xml = tmp_path / "big.xml"
    big_xml.write_text("<doc>" + ("a" * 512) + "</doc>", encoding="utf-8")
    monkeypatch.setenv("MAX_XML_EXTRACT_BYTES", "128")
    with pytest.raises(ExtractionError, match="limite de segurança"):
        extract_document(big_xml, "xml")


@pytest.mark.asyncio
async def test_stab24_notebooks_surrealql_allowlist_and_sources_cleanup_containment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import api.routers.notebooks as notebooks_router
    import api.routers.sources as sources_router

    # 1. Legacy notebooks router: aceita apenas ordenações permitidas e bloqueia injeções SurrealQL
    fake_query = AsyncMock(return_value=[])
    monkeypatch.setattr(notebooks_router, "repo_query", fake_query)

    await notebooks_router.get_notebooks(archived=None, order_by="created")
    called_sql = fake_query.await_args_list[-1].args[0]
    assert "ORDER BY created asc" in called_sql

    await notebooks_router.get_notebooks(archived=None, order_by="  NAME   DESC  ")
    called_sql_desc = fake_query.await_args_list[-1].args[0]
    assert "ORDER BY name desc" in called_sql_desc

    for bad_order in ("name; DELETE notebook", "created asc, id desc", "invalid asc", "updated side_effect"):
        with pytest.raises(InvalidInputError):
            await notebooks_router.get_notebooks(archived=None, order_by=bad_order)

    # 2. Legacy sources _cleanup_uploaded_file: remove somente arquivo próprio em UPLOADS_FOLDER
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    monkeypatch.setattr(sources_router, "UPLOADS_FOLDER", str(uploads_dir))

    owned_file = uploads_dir / "req_upload.pdf"
    owned_file.write_bytes(b"%PDF-owned")
    other_file = uploads_dir / "other_user.pdf"
    other_file.write_bytes(b"%PDF-other")
    outside_file = outside_dir / "keep.pdf"
    outside_file.write_bytes(b"%PDF-outside")

    fake_upload = MagicMock()
    sources_router._cleanup_uploaded_file(str(owned_file), fake_upload)
    assert not owned_file.exists()
    assert other_file.exists()
    assert outside_file.exists()

    # Path traversal com '..' tentando atingir outside_file ou other_file fora do caminho exato é bloqueado
    sources_router._cleanup_uploaded_file(str(uploads_dir / ".." / "outside" / "keep.pdf"), fake_upload)
    assert outside_file.exists()

    # Arquivo inexistente (remoção concorrente) e symlink não geram exceção nem removem destino externo
    sources_router._cleanup_uploaded_file(str(owned_file), fake_upload)
    if os.name != "nt":
        sym = uploads_dir / "sym.pdf"
        sym.symlink_to(outside_file)
        sources_router._cleanup_uploaded_file(str(sym), fake_upload)
        assert outside_file.exists()


def test_stab25_production_app_routes_exclude_legacy_and_openapi(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.bucketows_app import create_bucketows_app, iter_registered_routes

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("ALLOW_DEV_SECRET_FALLBACK", raising=False)
    app = create_bucketows_app()
    paths = {
        str(getattr(r, "path", ""))
        for r in iter_registered_routes(app.routes)
        if getattr(r, "path", None) and getattr(r, "methods", None)
    }

    assert "/" in paths
    assert "/health" in paths
    for forbidden_prefix in ("/docs", "/redoc", "/openapi.json", "/notebooks", "/sources", "/api/notebooks", "/api/sources"):
        assert all(not p.startswith(forbidden_prefix) for p in paths), f"Rota proibida exposta em produção: {paths}"
    assert any(p.startswith("/api/v1/") for p in paths)

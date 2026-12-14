"""Testes de integração reais contra SurrealDB v2.7.0 no Docker Desktop.

Requer container isolado ativo (`deploy/compose.integration.yml`, porta padrão 18000)
e variável `BUCKETOWS_RUN_SURREAL_INTEGRATION=1` (ou conexão disponível).
"""

from __future__ import annotations

import os
import socket
import uuid
from typing import Any, List

import pytest
import pytest_asyncio

from open_notebook.database.async_migrate import AsyncMigrationManager
from open_notebook.database.repository import repo_query

SURREAL_HOST = "127.0.0.1"
SURREAL_PORT = int(os.environ.get("INT_SURREAL_PORT", "18000"))


def _surreal_reachable() -> bool:
    try:
        with socket.create_connection((SURREAL_HOST, SURREAL_PORT), timeout=1.5):
            return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _surreal_reachable(),
    reason="SurrealDB de integração (porta 18000) não está ativo no Docker Desktop.",
)


@pytest_asyncio.fixture(autouse=True)
async def _surreal_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURREAL_URL", f"ws://{SURREAL_HOST}:{SURREAL_PORT}/rpc")
    monkeypatch.setenv("SURREAL_NAMESPACE", "bucketows_int")
    monkeypatch.setenv("SURREAL_DATABASE", "bucketows_int")
    monkeypatch.setenv("SURREAL_USER", "int_root")
    monkeypatch.setenv("SURREAL_PASSWORD", "int_root_password_change")


@pytest.mark.asyncio
async def test_migrations_reach_version_31_and_runtime_user_connects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr = AsyncMigrationManager()
    if await mgr.needs_migration():
        await mgr.run_migration_up()
    version = await mgr.get_current_version()
    assert version == 31

    # Validar autenticação com usuário de runtime criado pelo bootstrap
    monkeypatch.setenv("SURREAL_USER", "bucketows_app")
    monkeypatch.setenv("SURREAL_PASSWORD", "int_app_password_change")
    res = await repo_query("RETURN 1;")
    assert res == [1] or res == [{"result": 1}] or bool(res)


@pytest.mark.asyncio
async def test_surrealdb_scoped_rag_functions_enforce_zero_leak_and_pt_analyzer() -> None:
    suffix = uuid.uuid4().hex[:8]
    user_id = f"user:int_u_{suffix}"
    lib_a = f"library:int_la_{suffix}"
    lib_b = f"library:int_lb_{suffix}"
    doc_a = f"document:int_da_{suffix}"
    doc_b = f"document:int_db_{suffix}"
    chunk_a = f"extracted_chunk:int_ca_{suffix}"
    chunk_b = f"extracted_chunk:int_cb_{suffix}"

    await repo_query(
        f"""
        CREATE {user_id} SET
            username = $uname,
            full_name = 'Usuário Integração',
            status = 'active';
        CREATE {lib_a} SET
            name = 'Biblioteca Alfa',
            visibility = 'private',
            owner_id = {user_id};
        CREATE {lib_b} SET
            name = 'Biblioteca Beta',
            visibility = 'private',
            owner_id = {user_id};
        CREATE {doc_a} SET
            library_id = {lib_a},
            title = 'Manual de Segurança Local',
            format = 'pdf',
            owner_id = {user_id},
            status = 'indexed';
        CREATE {doc_b} SET
            library_id = {lib_b},
            title = 'Segredo Corporativo Restrito',
            format = 'pdf',
            owner_id = {user_id},
            status = 'indexed';
        CREATE {chunk_a} SET
            document_id = {doc_a},
            document_version_id = 'v1',
            library_id = {lib_a},
            chunk_index = 0,
            content = 'Política de segurança e criptografia Argon2id no BucketOWS.',
            page_number = 3,
            embedding = [0.9, 0.1, 0.0];
        CREATE {chunk_b} SET
            document_id = {doc_b},
            document_version_id = 'v1',
            library_id = {lib_b},
            chunk_index = 0,
            content = 'Segurança restrita beta com chave confidencial XYZ-999.',
            page_number = 1,
            embedding = [1.0, 0.0, 0.0];
        """,
        {"uname": f"int_user_{suffix}"},
    )

    try:
        # 1. Escopo vazio NUNCA retorna pesquisa global
        empty_vec = await repo_query(
            "RETURN fn::bucketows_vector_search([1.0, 0.0, 0.0], 10, 0.1, []);"
        )
        assert empty_vec == []

        empty_txt = await repo_query(
            "RETURN fn::bucketows_text_search('seguranca', 10, []);"
        )
        assert empty_txt == []

        # 2. Vetorial escopada apenas a doc_a nunca vaza doc_b mesmo doc_b tendo maior similaridade (1.0)
        scoped_vec: List[Any] = await repo_query(
            f"RETURN fn::bucketows_vector_search([1.0, 0.0, 0.0], 10, 0.5, [{doc_a}]);"
        )
        assert len(scoped_vec) == 1
        assert scoped_vec[0]["document_id"] == doc_a
        assert scoped_vec[0]["page_number"] == 3

        # 3. Lexical PT-BR (ascii fold: 'seguranca' -> 'segurança') isolada em doc_a
        scoped_txt: List[Any] = await repo_query(
            f"RETURN fn::bucketows_text_search('seguranca', 10, [{doc_a}]);"
        )
        assert len(scoped_txt) == 1
        assert scoped_txt[0]["document_id"] == doc_a
        assert "Argon2id" in scoped_txt[0]["content"]
    finally:
        await repo_query(
            f"DELETE {chunk_a}, {chunk_b}, {doc_a}, {doc_b}, {lib_a}, {lib_b}, {user_id};"
        )

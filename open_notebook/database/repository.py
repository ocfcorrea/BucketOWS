import asyncio
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TypeVar, Union

from loguru import logger
from surrealdb import AsyncSurreal, RecordID  # type: ignore
from surrealdb.data.types.table import Table  # type: ignore

from open_notebook.database.session_tokens import (
    credential_cache_key,
    get_cached_token,
    invalidate_token,
    store_token,
)
from open_notebook.database.state_store import (
    SurrealMutationIndeterminateError,
    SurrealTransportTimeoutError,
    get_surreal_connect_timeout,
    get_surreal_rpc_timeout,
)
from open_notebook.exceptions import DatabaseOperationError
from open_notebook.utils.proxy import ensure_internal_no_proxy

# Keep the internal SurrealDB websocket out of any configured HTTP proxy
# (issue #1160). Runs at import time - i.e. before any db_connection() can be
# opened - so it protects every entrypoint (API + worker) that touches the DB.
ensure_internal_no_proxy()

T = TypeVar("T", Dict[str, Any], List[Dict[str, Any]])

# Bare SurrealDB table/relation identifier: no ':', whitespace, or query
# syntax. Used to validate the parts of RELATE/UPSERT/UPDATE that name a
# table or edge-relation and therefore can't be bound as a query parameter
# (SurrealQL only allows binding record/table *values*, not identifiers in
# that position).
_IDENTIFIER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


def _ensure_safe_identifier(value: str, kind: str) -> str:
    """Validate a table/relationship name before it is interpolated into a query."""
    if not isinstance(value, str) or not _IDENTIFIER_RE.match(value):
        raise ValueError(f"Invalid {kind} name: {value!r}")
    return value


def _get_env_or_default(name: str, default: str) -> str:
    value = os.getenv(name)
    return value if value else default


def get_database_url() -> str:
    """Get database URL with backward compatibility"""
    surreal_url = os.getenv("SURREAL_URL")
    if surreal_url:
        return surreal_url

    # Fallback to the legacy variables. SURREAL_ADDRESS may already carry the
    # port ("host:8000", "[::1]:8000"); SURREAL_PORT only applies when it doesn't.
    address = os.getenv("SURREAL_ADDRESS", "localhost")
    if ":" not in address.rsplit("]", 1)[-1]:
        address = f"{address}:{os.getenv('SURREAL_PORT', '8000')}"
    return f"ws://{address}/rpc"


def get_database_password() -> str:
    """Get password with backward compatibility"""
    return os.getenv("SURREAL_PASSWORD") or os.getenv("SURREAL_PASS") or "root"


def get_database_namespace() -> str:
    """Get configured SurrealDB namespace."""
    return _get_env_or_default("SURREAL_NAMESPACE", "open_notebook")


def get_database_name() -> str:
    """Get configured SurrealDB database name."""
    return _get_env_or_default("SURREAL_DATABASE", "open_notebook")


def apply_database_defaults() -> None:
    """Give the job queue Open Notebook's namespace and database defaults.

    surreal-commands stores the ``command`` records and defaults both
    settings to ``test``, while Open Notebook defaults them to
    ``open_notebook``. With the variables unset the two used different
    databases, and every read of ``command`` through Open Notebook's own
    connection (the sources list, podcast episode status) found nothing
    (#1466). Writing the resolved values back keeps an explicitly set value
    and makes both libraries read the same one. surreal-commands reads the
    environment when it first connects, so this runs once at startup, in the
    API and in the worker.
    """
    os.environ["SURREAL_NAMESPACE"] = get_database_namespace()
    os.environ["SURREAL_DATABASE"] = get_database_name()


def parse_record_ids(obj: Any) -> Any:
    """Recursively parse and convert RecordIDs into strings."""
    if isinstance(obj, dict):
        return {k: parse_record_ids(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [parse_record_ids(item) for item in obj]
    elif isinstance(obj, RecordID):
        return str(obj)
    return obj


def ensure_record_id(value: Union[str, RecordID]) -> RecordID:
    """Ensure a value is a RecordID.

    Normalises double-prefixed IDs like ``source:source:xyz`` down to
    ``source:xyz`` because LLM outputs occasionally emit citations that
    re-prepend the type prefix (e.g. `[source:source:abc]`). Without this,
    the fetch endpoint would receive a malformed ID and 404.
    """
    if isinstance(value, RecordID):
        return value
    if isinstance(value, str) and ":" in value:
        table, _, rest = value.partition(":")
        while rest.startswith(f"{table}:"):
            rest = rest[len(table) + 1 :]
        value = f"{table}:{rest}"
    return RecordID.parse(value)


async def _abort_async_ws_connection(
    db: Any, *, sock: Any = None, recv_task: Any = None
) -> None:
    """Encerra o transporte WebSocket assíncrono sem aguardar indefinidamente close handshake.

    ``sock``/``recv_task`` podem ser capturados antes de ``db.close()`` porque o
    ``finally`` do SDK limpa esses atributos mesmo quando o fechamento é cancelado.
    """
    if recv_task is None:
        recv_task = getattr(db, "recv_task", None)
    if sock is None:
        sock = getattr(db, "socket", None)
    if recv_task is not None and not recv_task.done():
        recv_task.cancel()
        try:
            await asyncio.wait_for(recv_task, timeout=0.5)
        except Exception:
            pass
    if sock is not None:
        transport = getattr(sock, "transport", None)
        if transport is not None and hasattr(transport, "abort"):
            try:
                transport.abort()
            except Exception:
                pass
        try:
            await asyncio.wait_for(sock.close(), timeout=0.5)
        except Exception:
            pass
    try:
        db.socket = None
        db.recv_task = None
    except Exception:
        pass


def _install_async_bounded_transport(
    db: Any, *, connect_timeout: float, rpc_timeout: float
) -> Any:
    """Aplica timeouts finitos e descarte de socket comprometido no AsyncWsSurrealConnection."""
    if not (
        hasattr(db, "_send")
        and hasattr(db, "connect")
        and hasattr(db, "raw_url")
        and hasattr(db, "qry")
    ):
        return db

    orig_connect = db.connect

    async def _bounded_connect(url_arg: Optional[str] = None) -> None:
        try:
            await asyncio.wait_for(orig_connect(url_arg), timeout=connect_timeout)
        except (asyncio.TimeoutError, TimeoutError) as exc:
            await _abort_async_ws_connection(db)
            raise SurrealTransportTimeoutError(
                f"Timeout ao conectar AsyncSurreal após {connect_timeout:.2f}s.",
                operation="connect",
                indeterminate=False,
            ) from exc

    async def _bounded_send(
        message: Any, process: str, bypass: bool = False
    ) -> Dict[str, Any]:
        await db.connect()
        assert db.socket is not None and db.loop is not None
        fut = db.loop.create_future()
        query_id = message.id
        db.qry[query_id] = fut
        deadline = db.loop.time() + rpc_timeout
        send_attempted = False
        sent_to_wire = False
        try:
            send_attempted = True
            await asyncio.wait_for(
                db.socket.send(message.WS_CBOR_DESCRIPTOR),
                timeout=rpc_timeout,
            )
            sent_to_wire = True
            del message
            rem = deadline - db.loop.time()
            if rem <= 0:
                raise asyncio.TimeoutError("Deadline RPC excedido após envio AsyncSurreal.")
            response = await asyncio.wait_for(fut, timeout=rem)
        except (asyncio.TimeoutError, TimeoutError) as exc:
            await _abort_async_ws_connection(db)
            possibly_sent = bool(sent_to_wire or send_attempted)
            if possibly_sent and process == "query":
                raise SurrealMutationIndeterminateError(
                    f"Timeout AsyncSurreal durante/após envio de '{process}' ({rpc_timeout:.2f}s); estado no servidor é indeterminado.",
                    operation=process,
                ) from exc
            raise SurrealTransportTimeoutError(
                f"Timeout AsyncSurreal durante '{process}' ({rpc_timeout:.2f}s).",
                operation=process,
                indeterminate=possibly_sent,
            ) from exc
        finally:
            db.qry.pop(query_id, None)

        if bypass is False:
            db.check_response_for_error(response, process)
        if not isinstance(response, dict):
            return {}
        return response

    db.connect = _bounded_connect
    db._send = _bounded_send
    return db


@asynccontextmanager
async def db_connection():
    url = get_database_url()
    connect_timeout = get_surreal_connect_timeout()
    rpc_timeout = get_surreal_rpc_timeout()
    db = _install_async_bounded_transport(
        AsyncSurreal(url),
        connect_timeout=connect_timeout,
        rpc_timeout=rpc_timeout,
    )
    username = os.environ.get("SURREAL_USER")
    password = get_database_password()
    ns = get_database_namespace()
    db_name = get_database_name()
    auth_scope = os.environ.get("SURREAL_AUTH_SCOPE", "auto").strip().lower()

    def _cache_key(scope: str):
        return credential_cache_key(
            url=url,
            username=username or "",
            password=password,
            scope=scope,
        )

    async def _authenticate_cached(key) -> bool:
        token = get_cached_token(key)
        if not token:
            return False
        try:
            await db.authenticate(token)
        except Exception:
            invalidate_token(key, token)
            raise
        return True

    try:
        if auth_scope == "root":
            root_key = _cache_key("root")
            if not await _authenticate_cached(root_key):
                token = await db.signin({"username": username, "password": password})
                if token:
                    store_token(root_key, token)
        elif auth_scope == "database":
            db_key = _cache_key(f"db:{ns}:{db_name}")
            if not await _authenticate_cached(db_key):
                token = await db.signin(
                    {
                        "username": username,
                        "password": password,
                        "namespace": ns,
                        "database": db_name,
                    }
                )
                if token:
                    store_token(db_key, token)
        else:
            db_key = _cache_key(f"db:{ns}:{db_name}")
            root_key = _cache_key("root")
            # Modo auto: o escopo de banco é sempre tentado primeiro. Um JWT root
            # armazenado por outro cliente/processo só pode ser usado no fallback
            # autorizado após a recusa do login de banco, nunca para evitar essa tentativa.
            cached_token = get_cached_token(db_key)
            if cached_token is not None:
                try:
                    await db.authenticate(cached_token)
                except Exception:
                    invalidate_token(db_key, cached_token)
                    raise
            else:
                try:
                    token = await db.signin(
                        {
                            "username": username,
                            "password": password,
                            "namespace": ns,
                            "database": db_name,
                        }
                    )
                    if token:
                        store_token(db_key, token)
                except Exception as db_signin_err:
                    # Permite credenciais de nível root (ex.: bootstrap/migrations) sem exigir SURREAL_AUTH_SCOPE
                    if (
                        "authentication" in str(db_signin_err).lower()
                        or "namespace" in str(db_signin_err).lower()
                    ):
                        cached_root = get_cached_token(root_key)
                        if cached_root is not None:
                            try:
                                await db.authenticate(cached_root)
                            except Exception:
                                invalidate_token(root_key, cached_root)
                                raise
                        else:
                            token = await db.signin(
                                {"username": username, "password": password}
                            )
                            if token:
                                store_token(root_key, token)
                    else:
                        raise

        await db.use(ns, db_name)
    except BaseException:
        captured_sock = getattr(db, "socket", None)
        captured_recv_task = getattr(db, "recv_task", None)
        try:
            await asyncio.wait_for(db.close(), timeout=min(2.0, rpc_timeout))
        except Exception:
            await _abort_async_ws_connection(
                db, sock=captured_sock, recv_task=captured_recv_task
            )
        raise
    try:
        yield db
    finally:
        captured_sock = getattr(db, "socket", None)
        captured_recv_task = getattr(db, "recv_task", None)
        try:
            await asyncio.wait_for(db.close(), timeout=min(2.0, rpc_timeout))
        except Exception:
            await _abort_async_ws_connection(
                db, sock=captured_sock, recv_task=captured_recv_task
            )


async def repo_query(
    query_str: str, vars: Optional[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    """Execute a SurrealQL query and return the results"""

    async with db_connection() as connection:
        try:
            result = parse_record_ids(await connection.query(query_str, vars))
            if isinstance(result, str):
                raise RuntimeError(result)
            return result
        except RuntimeError as e:
            # RuntimeError is raised for retriable transaction conflicts - log at debug to avoid noise
            logger.debug(str(e))
            raise
        except Exception as e:
            logger.exception(e)
            raise


async def repo_create(table: str, data: Dict[str, Any]) -> Dict[str, Any]:
    """Create a new record in the specified table"""
    # Remove 'id' attribute if it exists in data
    data.pop("id", None)
    data["created"] = datetime.now(timezone.utc)
    data["updated"] = datetime.now(timezone.utc)
    try:
        async with db_connection() as connection:
            result = parse_record_ids(await connection.insert(table, data))
            # SurrealDB may return a string error message instead of the expected record
            if isinstance(result, str):
                raise RuntimeError(result)
            return result
    except RuntimeError as e:
        logger.error(str(e))
        raise
    except Exception as e:
        logger.exception(e)
        raise RuntimeError("Failed to create record")


async def repo_relate(
    source: Union[str, RecordID],
    relationship: str,
    target: Union[str, RecordID],
    data: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Create a relationship between two records with optional data"""
    if data is None:
        data = {}
    # relationship is an edge-table name, not a record value, so it can't be
    # bound as a query parameter; validate it against an identifier allowlist
    # instead of trusting the caller. source/target are always bound.
    _ensure_safe_identifier(relationship, "relationship")
    query = f"RELATE $source->{relationship}->$target CONTENT $data;"
    # logger.debug(f"Relate query: {query}")

    return await repo_query(
        query,
        {
            "source": ensure_record_id(source),
            "target": ensure_record_id(target),
            "data": data,
        },
    )


async def repo_upsert(
    table: str, id: Optional[str], data: Dict[str, Any], add_timestamp: bool = False
) -> List[Dict[str, Any]]:
    """Create or update a record in the specified table"""
    data.pop("id", None)
    if add_timestamp:
        data["updated"] = datetime.now(timezone.utc)
    _ensure_safe_identifier(table, "table")
    target: Union[RecordID, Table] = ensure_record_id(id) if id else Table(table)
    query = "UPSERT $target MERGE $data;"
    return await repo_query(query, {"target": target, "data": data})


async def repo_update(
    table: str, id: Union[str, RecordID], data: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """Update an existing record by table and id"""
    # If id already contains the table name, use it as is
    try:
        _ensure_safe_identifier(table, "table")
        if isinstance(id, RecordID):
            record_id: RecordID = id
        elif ":" in id and id.startswith(f"{table}:"):
            record_id = ensure_record_id(id)
        else:
            record_id = RecordID(table, id)
        data.pop("id", None)
        if "created" in data and isinstance(data["created"], str):
            data["created"] = datetime.fromisoformat(data["created"])
        data["updated"] = datetime.now(timezone.utc)
        query = "UPDATE $target MERGE $data;"
        # logger.debug(f"Update query: {query}")
        result = await repo_query(query, {"target": record_id, "data": data})
        # if isinstance(result, list):
        #     return [_return_data(item) for item in result]
        return parse_record_ids(result)
    except Exception as e:
        raise RuntimeError(f"Failed to update record: {str(e)}")


async def repo_delete(record_id: Union[str, RecordID]):
    """Delete a record by record id"""

    try:
        async with db_connection() as connection:
            result = await connection.delete(ensure_record_id(record_id))
    except Exception as e:
        logger.exception(e)
        raise RuntimeError(f"Failed to delete record: {str(e)}")
    # SurrealDB may return a string error message (e.g. a retriable transaction
    # conflict) instead of raising; don't report that as a successful delete
    if isinstance(result, str):
        logger.debug(result)
        raise DatabaseOperationError(f"Failed to delete record: {result}")
    return result


async def repo_insert(
    table: str,
    data: List[Dict[str, Any]],
    batch_size: int = 50,
) -> List[Dict[str, Any]]:
    """Insert records in bounded batches using a single database connection."""
    if not data:
        return []
    if isinstance(data, dict):
        data = [data]

    results = []
    if batch_size <= 0:
        raise ValueError("batch_size must be greater than zero")
    async with db_connection() as connection:
        for i in range(0, len(data), batch_size):
            chunk = data[i : i + batch_size]
            try:
                result = parse_record_ids(await connection.insert(table, chunk))
                # SurrealDB may return a string error message instead of the expected records
                if isinstance(result, str):
                    raise RuntimeError(result)
                if isinstance(result, list):
                    results.extend(result)
                elif result is not None:
                    results.append(result)
            except RuntimeError as e:
                # Log transaction conflicts at debug level (they are expected during concurrent operations)
                error_str = str(e).lower()
                if "transaction" in error_str or "conflict" in error_str:
                    logger.debug(str(e))
                else:
                    logger.error(str(e))
                raise
            except Exception as e:
                logger.exception(e)
                raise RuntimeError("Failed to create record")
    return results

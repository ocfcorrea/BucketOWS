import os
import tempfile
from pathlib import Path
from typing import MutableMapping


def _resolve_runtime_dir(env_name: str, subpath: str) -> str:
    explicit = os.environ.get(env_name, "").strip()
    if explicit:
        return explicit
    storage_root = os.environ.get("STORAGE_ROOT", "").strip()
    if storage_root:
        return str(Path(storage_root) / "tmp" / subpath)
    return str(Path("./data") / subpath)


def _safe_makedirs(path: str) -> str:
    try:
        os.makedirs(path, exist_ok=True)
        return path
    except PermissionError:
        fallback = str(Path(tempfile.gettempdir()) / "bucketows" / Path(path).name)
        os.makedirs(fallback, exist_ok=True)
        return fallback


# ROOT DATA FOLDER (BucketOWS usa STORAGE_ROOT/tmp em containers não-root)
DATA_FOLDER = os.environ.get("STORAGE_ROOT", "").strip() or "./data"

# Referência mantida apenas para compatibilidade de imports; BucketOWS persiste sessões no SurrealDB (DEC-032)
sqlite_folder = _resolve_runtime_dir("BUCKETOWS_SQLITE_DIR", "sqlite-db")
LANGGRAPH_CHECKPOINT_FILE = f"{sqlite_folder}/checkpoints.sqlite"

# UPLOADS / PODCASTS TEMPORÁRIOS
UPLOADS_FOLDER = _safe_makedirs(_resolve_runtime_dir("BUCKETOWS_UPLOADS_DIR", "uploads"))
PODCASTS_FOLDER = _safe_makedirs(_resolve_runtime_dir("BUCKETOWS_PODCASTS_DIR", "podcasts"))

# TIKTOKEN CACHE FOLDER
# Reads TIKTOKEN_CACHE_DIR from the environment so Docker can redirect the cache
# to a path outside /data/ (which is typically volume-mounted and would hide the
# pre-baked encoding baked into the image at build time).
TIKTOKEN_CACHE_DIR = _safe_makedirs(
    os.environ.get("TIKTOKEN_CACHE_DIR", "").strip()
    or _resolve_runtime_dir("BUCKETOWS_TIKTOKEN_DIR", "tiktoken-cache")
)

# LLM TIMEOUT
# Since esperanto 2.28, to_langchain() enforces ESPERANTO_LLM_TIMEOUT on every
# provider (default 60 s; before, most providers used their SDK default and
# Ollama waited forever). 60 s cuts off long answers and slow local models, so
# Open Notebook defaults it to 180 s, well below the web UI's 600 s request
# timeout (NEXT_PUBLIC_API_TIMEOUT_MS). An explicit value always wins. Both the API and
# the worker import this module before any model is created.
DEFAULT_LLM_TIMEOUT_SECONDS = 180


def ensure_llm_timeout_default(environ: MutableMapping[str, str] = os.environ) -> None:
    """Set ESPERANTO_LLM_TIMEOUT to Open Notebook's default when unset or blank."""
    if not environ.get("ESPERANTO_LLM_TIMEOUT", "").strip():
        environ["ESPERANTO_LLM_TIMEOUT"] = str(DEFAULT_LLM_TIMEOUT_SECONDS)


ensure_llm_timeout_default()

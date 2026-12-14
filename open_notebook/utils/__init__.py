"""
Utils package for Open Notebook.

To avoid circular or heavy-dependency imports in slim worker containers
(such as `bucketows-transcriber`), submodules are resolved lazily via PEP 562.
"""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_ATTRS = {
    # Chunking
    "CHUNK_SIZE": ".chunking",
    "ContentType": ".chunking",
    "chunk_text": ".chunking",
    "detect_content_type": ".chunking",
    "detect_content_type_from_extension": ".chunking",
    "detect_content_type_from_heuristics": ".chunking",
    # Embedding
    "generate_embedding": ".embedding",
    "generate_embeddings": ".embedding",
    "mean_pool_embeddings": ".embedding",
    # Text utils
    "remove_non_ascii": ".text_utils",
    "remove_non_printable": ".text_utils",
    "parse_thinking_content": ".text_utils",
    "clean_thinking_content": ".text_utils",
    # Token utils
    "token_count": ".token_utils",
    "token_cost": ".token_utils",
    # Version utils
    "compare_versions": ".version_utils",
    "get_installed_version": ".version_utils",
    "get_version_from_github": ".version_utils",
    # Encryption utils
    "decrypt_value": ".encryption",
    "encrypt_value": ".encryption",
    # Model utils
    "full_model_dump": ".model_utils",
}

__all__ = list(_LAZY_ATTRS.keys())


def __getattr__(name: str) -> Any:
    mod_rel = _LAZY_ATTRS.get(name)
    if mod_rel is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(mod_rel, __name__)
    val = getattr(mod, name)
    globals()[name] = val
    return val

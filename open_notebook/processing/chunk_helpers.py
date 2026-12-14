"""Utilitários leves de chunking e embeddings compartilhados entre workers."""

from __future__ import annotations

from typing import List, Optional

import httpx

from open_notebook.processing.extractors import ExtractedSegment
from open_notebook.processing.queue import GPUConcurrencyController


def chunk_segments(
    segments: List[ExtractedSegment],
    *,
    max_chars: int = 1200,
    overlap_chars: int = 150,
) -> List[ExtractedSegment]:
    """Divide segmentos extraídos preservando página, capítulo, seção e timestamps."""
    chunks: List[ExtractedSegment] = []
    for seg in segments:
        txt = (seg.content or "").strip()
        if not txt:
            continue
        if len(txt) <= max_chars:
            chunks.append(
                ExtractedSegment(
                    order=len(chunks),
                    content=txt,
                    page_number=seg.page_number,
                    chapter=seg.chapter,
                    section=seg.section,
                    start_ms=seg.start_ms,
                    end_ms=seg.end_ms,
                )
            )
            continue
        start = 0
        step = max(200, max_chars - overlap_chars)
        while start < len(txt):
            piece = txt[start : start + max_chars].strip()
            if piece:
                chunks.append(
                    ExtractedSegment(
                        order=len(chunks),
                        content=piece,
                        page_number=seg.page_number,
                        chapter=seg.chapter,
                        section=seg.section,
                        start_ms=seg.start_ms,
                        end_ms=seg.end_ms,
                    )
                )
            if start + max_chars >= len(txt):
                break
            start += step
    return chunks


async def embed_texts_ollama(
    texts: List[str],
    *,
    base_url: str,
    model: str,
    gpu_controller: GPUConcurrencyController,
    timeout_seconds: float = 120.0,
) -> List[Optional[List[float]]]:
    """Gera embeddings em lote no Ollama sob controle distribuído de GPU."""
    if not texts:
        return []

    async def _invoke() -> List[Optional[List[float]]]:
        results: List[Optional[List[float]]] = []
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            for item in texts:
                resp = await client.post(
                    f"{base_url.rstrip('/')}/api/embed",
                    json={"model": model, "input": item},
                )
                resp.raise_for_status()
                payload = resp.json()
                embs = payload.get("embeddings") or []
                if embs and isinstance(embs[0], list):
                    results.append([float(x) for x in embs[0]])
                elif isinstance(payload.get("embedding"), list):
                    results.append([float(x) for x in payload["embedding"]])
                else:
                    results.append(None)
        return results

    return await gpu_controller.run_exclusive(f"embed:{model}", _invoke)

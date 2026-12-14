"""Benchmark sintético de modelos locais Ollama na GPU NVIDIA T1000 (Etapa 04)."""

from __future__ import annotations

import argparse
import os
import time
from typing import List

import httpx

CANDIDATE_CHAT_MODELS: List[str] = [
    "gemma4:e2b-it-qat",
    "qwen3:1.7b",
    "qwen3:4b",
    "gemma3:4b",
]

SYNTHETIC_PROMPT = (
    "Responda em português brasileiro com base apenas neste trecho: "
    "'O BucketOWS opera prioritariamente com modelos locais e exige autorização determinística.' "
    "Pergunta: Como o BucketOWS controla a autorização?"
)


def run_benchmark(base_url: str, models: List[str], num_ctx: int) -> int:
    print(f"[Benchmark T1000] Endpoint Ollama: {base_url} | num_ctx={num_ctx}")
    for model in models:
        t0 = time.perf_counter()
        try:
            resp = httpx.post(
                f"{base_url.rstrip('/')}/api/generate",
                json={
                    "model": model,
                    "prompt": SYNTHETIC_PROMPT,
                    "stream": False,
                    "options": {"num_ctx": num_ctx},
                },
                timeout=120.0,
            )
            elapsed = time.perf_counter() - t0
            if resp.status_code != 200:
                print(f" - {model}: FALHA HTTP {resp.status_code}")
                continue
            body = resp.json()
            eval_count = body.get("eval_count", 0)
            print(
                f" - {model}: {elapsed:.2f}s | tokens={eval_count} | "
                f"preview={str(body.get('response', ''))[:90]!r}"
            )
        except Exception as exc:
            print(f" - {model}: INDISPONÍVEL ({type(exc).__name__})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="bucketows-benchmark")
    parser.add_argument(
        "--ollama-url",
        default=os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
    )
    parser.add_argument("--num-ctx", type=int, default=4096)
    parser.add_argument("--models", nargs="*", default=CANDIDATE_CHAT_MODELS)
    args = parser.parse_args()
    return run_benchmark(args.ollama_url, args.models, args.num_ctx)


if __name__ == "__main__":
    raise SystemExit(main())

"""Validação automatizada de integridade documental do BucketOWS."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import List, Tuple
from urllib.parse import unquote

VALID_MERMAID_HEADERS = (
    "flowchart",
    "graph",
    "sequenceDiagram",
    "stateDiagram",
    "classDiagram",
    "erDiagram",
    "xychart-beta",
)

BUCKETOWS_DOC_FILES = [
    "README.md",
    "README.en.md",
    "llms.txt",
    "SECURITY.md",
    "THIRD-PARTY-NOTICES.md",
    "CHANGELOG.md",
]

BUCKETOWS_DOC_GLOBS = [
    "docs/*.md",
    "docs/getting-started/*.md",
    "docs/installation/*.md",
    "docs/reference/*.md",
    "docs/api/*.md",
    "docs/architecture/decisions/*.md",
]

MD_LINK_RE = re.compile(r"(?<!\!)\[[^\]]+\]\(([^)]+)\)")
MD_IMG_RE = re.compile(r"!\[[^\]]*\]\(([^)]+)\)")
HTML_MEDIA_RE = re.compile(r"""(?:src|href)=["']([^"']+)["']""")
MERMAID_RE = re.compile(r"```mermaid\s*\n(.*?)```", re.DOTALL)


def collect_doc_files(repo_root: Path) -> List[Path]:
    files: List[Path] = []
    for rel in BUCKETOWS_DOC_FILES:
        path = repo_root / rel
        if path.exists():
            files.append(path)
    for pattern in BUCKETOWS_DOC_GLOBS:
        files.extend(sorted(repo_root.glob(pattern)))
    seen = set()
    unique: List[Path] = []
    for f in files:
        resolved = f.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(f)
    return unique


def _strip_code_blocks(text: str) -> str:
    return re.sub(r"```.*?```", "", text, flags=re.DOTALL)


def check_links_and_assets(repo_root: Path, files: List[Path]) -> List[str]:
    errors: List[str] = []
    for doc_path in files:
        raw = doc_path.read_text(encoding="utf-8")
        # Não verificar links fictícios dentro de blocos ```...```
        body = _strip_code_blocks(raw)
        candidates: List[Tuple[str, str]] = []
        for target in MD_LINK_RE.findall(body):
            candidates.append(("link", target))
        for target in MD_IMG_RE.findall(body):
            candidates.append(("image", target))
        for target in HTML_MEDIA_RE.findall(body):
            candidates.append(("html", target))

        for kind, raw_target in candidates:
            target = raw_target.strip().split()[0]
            if (
                not target
                or target.startswith("#")
                or target.startswith("http://")
                or target.startswith("https://")
                or target.startswith("mailto:")
                or target.startswith("data:")
            ):
                continue
            path_part = unquote(target.split("#", 1)[0])
            if not path_part:
                continue
            resolved = (doc_path.parent / path_part).resolve()
            if not resolved.exists():
                rel_doc = doc_path.relative_to(repo_root)
                errors.append(f"{rel_doc}: destino {kind} inexistente '{target}'")
    return errors


def check_mermaid_blocks(repo_root: Path, files: List[Path]) -> List[str]:
    errors: List[str] = []
    for doc_path in files:
        raw = doc_path.read_text(encoding="utf-8")
        rel_doc = doc_path.relative_to(repo_root)
        for idx, block in enumerate(MERMAID_RE.findall(raw), start=1):
            lines = [ln.strip() for ln in block.splitlines() if ln.strip() and not ln.strip().startswith("%%")]
            if not lines:
                errors.append(f"{rel_doc}: bloco mermaid #{idx} vazio")
                continue
            first = lines[0]
            if not any(first.startswith(hdr) for hdr in VALID_MERMAID_HEADERS):
                errors.append(
                    f"{rel_doc}: bloco mermaid #{idx} com cabeçalho inválido '{first}'"
                )
    return errors


def check_env_parity(repo_root: Path) -> List[str]:
    env_file = repo_root / ".env.example"
    ref_file = repo_root / "docs" / "reference" / "environment-variables.md"
    errors: List[str] = []
    if not env_file.exists():
        return [".env.example não encontrado"]
    if not ref_file.exists():
        return ["docs/reference/environment-variables.md não encontrado"]

    ref_text = ref_file.read_text(encoding="utf-8")
    for line in env_file.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        var_name = stripped.split("=", 1)[0].strip()
        if f"`{var_name}`" not in ref_text:
            errors.append(
                f"Variável '{var_name}' presente em .env.example ausente em docs/reference/environment-variables.md"
            )
    return errors


def validate_all(repo_root: Path) -> List[str]:
    files = collect_doc_files(repo_root)
    errors: List[str] = []
    errors.extend(check_links_and_assets(repo_root, files))
    errors.extend(check_mermaid_blocks(repo_root, files))
    errors.extend(check_env_parity(repo_root))
    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    errors = validate_all(repo_root)
    if errors:
        for err in errors:
            print(f"[ERRO DOCS] {err}", file=sys.stderr)
        return 1
    files = collect_doc_files(repo_root)
    print(f"OK: {len(files)} documentos BucketOWS validados sem links quebrados nem desvios de variáveis.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

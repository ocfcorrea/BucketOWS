"""Preparação atômica por staging isolado e validação offline de modelos Faster Whisper (FIX-06)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional
from uuid import uuid4

PINNED_REVISIONS: Dict[str, str] = {
    "tiny": "d90ca5fe260221311c53c58e660288d3deb8d356",
    "base": "ebe41f70d5b6dfa9166e2c581c45c9c0cfc57b66",
    "small": "536b0662742c02347bc0e980a01041f333bce120",
}

REQUIRED_MODEL_FILES: tuple[str, ...] = (
    "config.json",
    "model.bin",
    "tokenizer.json",
    "vocabulary.txt",
)

META_FILENAME = ".model_meta.json"
REVISION_FILENAME = ".revision"
CHECKSUMS_FILENAME = "SHA256SUMS"


class WhisperModelIntegrityError(RuntimeError):
    """Modelo Whisper local ausente, incompleto, corrompido ou em revisão incompatível."""


def resolve_expected_revision(
    model_name: str,
    explicit_revision: Optional[str] = None,
) -> str:
    """Resolve a revisão esperada (explícita ou fixada) sem inventar hashes."""
    if explicit_revision is not None and explicit_revision.strip():
        return explicit_revision.strip()
    env_rev = os.environ.get("WHISPER_MODEL_REVISION", "").strip()
    if env_rev:
        return env_rev
    return PINNED_REVISIONS.get(model_name, "")


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 256)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def write_model_metadata(
    target_dir: Path,
    *,
    model_name: str,
    revision: str,
) -> Dict[str, Any]:
    """Grava metadados locais e SHA256SUMS pós-download (não equivalem a assinatura upstream)."""
    hashes: Dict[str, str] = {}
    for fname in REQUIRED_MODEL_FILES:
        fpath = target_dir / fname
        if not fpath.is_file() or fpath.stat().st_size <= 0:
            raise WhisperModelIntegrityError(
                f"Arquivo obrigatório ausente ou vazio no modelo Whisper '{model_name}': {fname}"
            )
        hashes[fname] = compute_file_sha256(fpath)

    (target_dir / REVISION_FILENAME).write_text(f"{revision}\n", encoding="utf-8")
    (target_dir / CHECKSUMS_FILENAME).write_text(
        "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())),
        encoding="utf-8",
    )
    meta: Dict[str, Any] = {
        "model_name": model_name,
        "revision": revision,
        "hash_verification_scope": "local_post_download_only",
        "upstream_trusted_hashes_verified": False,
        "files": hashes,
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    (target_dir / META_FILENAME).write_text(
        json.dumps(meta, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return meta


def _parse_sha256sums(checksums_path: Path) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    for raw_line in checksums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise WhisperModelIntegrityError(f"Linha inválida em {CHECKSUMS_FILENAME}: {line!r}")
        digest, fname = parts[0].strip().lower(), parts[1].strip()
        if len(digest) != 64:
            raise WhisperModelIntegrityError(f"Digest SHA-256 inválido em {CHECKSUMS_FILENAME}: {fname}")
        parsed[fname] = digest
    return parsed


def validate_local_model_dir(
    target_dir: Path,
    *,
    expected_model_name: Optional[str] = None,
    expected_revision: Optional[str] = None,
    require_checksums: bool = False,
    verify_load: Optional[Callable[[Path], None]] = None,
) -> Dict[str, Any]:
    """Valida completude, identidade, revisão e integridade em disco de um diretório Whisper."""
    if not target_dir.exists() or not target_dir.is_dir():
        raise WhisperModelIntegrityError(f"Diretório de modelo Whisper inexistente: {target_dir}")

    actual_hashes: Dict[str, str] = {}
    for fname in REQUIRED_MODEL_FILES:
        fpath = target_dir / fname
        if not fpath.is_file():
            raise WhisperModelIntegrityError(
                f"Modelo Whisper incompleto em '{target_dir}': arquivo obrigatório ausente '{fname}'."
            )
        if fpath.stat().st_size <= 0:
            raise WhisperModelIntegrityError(
                f"Modelo Whisper corrompido em '{target_dir}': arquivo vazio '{fname}'."
            )
        actual_hashes[fname] = compute_file_sha256(fpath)

    meta: Dict[str, Any] = {}
    meta_path = target_dir / META_FILENAME
    if meta_path.is_file():
        try:
            loaded = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise WhisperModelIntegrityError(
                f"Metadados '{META_FILENAME}' corrompidos em '{target_dir}'."
            ) from exc
        if not isinstance(loaded, dict):
            raise WhisperModelIntegrityError(f"Metadados '{META_FILENAME}' inválidos em '{target_dir}'.")
        meta = loaded

    if expected_model_name:
        meta_model = str(meta.get("model_name") or "").strip()
        if meta_model and meta_model != expected_model_name:
            raise WhisperModelIntegrityError(
                f"Identidade do modelo divergente em '{target_dir}': "
                f"esperado '{expected_model_name}', encontrado '{meta_model}'."
            )

    rev_path = target_dir / REVISION_FILENAME
    stored_rev = ""
    if rev_path.is_file():
        stored_rev = rev_path.read_text(encoding="utf-8").strip()
    elif meta.get("revision"):
        stored_rev = str(meta["revision"]).strip()

    if expected_revision:
        if not stored_rev or stored_rev != expected_revision:
            raise WhisperModelIntegrityError(
                f"Revisão do modelo em '{target_dir}' ({stored_rev or 'ausente'}) "
                f"diverge da revisão solicitada ({expected_revision})."
            )

    checksums_path = target_dir / CHECKSUMS_FILENAME
    if checksums_path.is_file():
        recorded = _parse_sha256sums(checksums_path)
        for fname in REQUIRED_MODEL_FILES:
            if fname not in recorded:
                raise WhisperModelIntegrityError(
                    f"Arquivo obrigatório '{fname}' ausente em {CHECKSUMS_FILENAME}."
                )
            if recorded[fname] != actual_hashes[fname]:
                raise WhisperModelIntegrityError(
                    f"Integridade local violada para '{fname}' em '{target_dir}': "
                    f"esperado {recorded[fname]}, calculado {actual_hashes[fname]}."
                )
    elif require_checksums:
        raise WhisperModelIntegrityError(
            f"Arquivo {CHECKSUMS_FILENAME} ausente em '{target_dir}'."
        )

    meta_files = meta.get("files")
    if isinstance(meta_files, dict):
        for fname in REQUIRED_MODEL_FILES:
            rec_digest = str(meta_files.get(fname) or "").strip().lower()
            if rec_digest and rec_digest != actual_hashes[fname]:
                raise WhisperModelIntegrityError(
                    f"Digest em {META_FILENAME} diverge para '{fname}' em '{target_dir}'."
                )

    if verify_load is not None:
        try:
            verify_load(target_dir)
        except WhisperModelIntegrityError:
            raise
        except Exception as exc:
            raise WhisperModelIntegrityError(
                f"Falha ao validar carregamento offline do modelo em '{target_dir}': {exc}"
            ) from exc

    return {
        "path": str(target_dir),
        "model_name": expected_model_name or meta.get("model_name") or "",
        "revision": stored_rev,
        "hash_verification_scope": meta.get("hash_verification_scope", "local_post_download_only"),
        "upstream_trusted_hashes_verified": False,
        "files": actual_hashes,
    }


def _default_download_into_staging(staging_dir: Path, model_name: str, ref: str) -> None:
    """Baixa arquivos do modelo no diretório de staging isolado via HF Hub ou CDN direto."""
    repo_id = f"Systran/faster-whisper-{model_name}"
    hub_err: Optional[Exception] = None
    try:
        from huggingface_hub import snapshot_download

        snapshot_download(
            repo_id=repo_id,
            revision=ref,
            local_dir=str(staging_dir),
            allow_patterns=list(REQUIRED_MODEL_FILES),
        )
        return
    except Exception as exc:
        hub_err = exc

    base_url = f"https://huggingface.co/{repo_id}/resolve/{ref}"
    for fname in REQUIRED_MODEL_FILES:
        dest = staging_dir / fname
        tmp = staging_dir / f".{fname}.part"
        req = urllib.request.Request(f"{base_url}/{fname}", headers={"User-Agent": "BucketOWS/0.1"})
        total = 0
        try:
            with urllib.request.urlopen(req, timeout=180) as resp, open(tmp, "wb") as fh:
                while True:
                    chunk = resp.read(1024 * 256)
                    if not chunk:
                        break
                    total += len(chunk)
                    fh.write(chunk)
            if total == 0:
                raise WhisperModelIntegrityError(f"Arquivo vazio baixado do HF: {fname}")
            os.replace(tmp, dest)
        except Exception as cdn_exc:
            tmp.unlink(missing_ok=True)
            raise WhisperModelIntegrityError(
                f"Falha ao baixar '{fname}' de '{repo_id}@{ref}' (hub={hub_err}; cdn={cdn_exc})."
            ) from cdn_exc


def _default_verify_whisper_load(target_dir: Path) -> None:
    import faster_whisper

    faster_whisper.WhisperModel(
        str(target_dir),
        device="cpu",
        compute_type="int8",
        local_files_only=True,
    )


def _atomic_swap_directory(
    staging_dir: Path,
    active_dir: Path,
    *,
    post_swap_check: Optional[Callable[[Path], Any]] = None,
) -> None:
    """Ativa staging_dir em active_dir mantendo backup anterior até confirmar o novo modelo."""
    if not active_dir.exists():
        os.replace(staging_dir, active_dir)
        if post_swap_check is not None:
            try:
                post_swap_check(active_dir)
            except BaseException:
                if active_dir.exists():
                    failed_dir = active_dir.parent / f".failed-{active_dir.name}-{uuid4().hex}"
                    try:
                        os.replace(active_dir, failed_dir)
                        shutil.rmtree(failed_dir, ignore_errors=True)
                    except OSError:
                        pass
                raise
        return

    backup_dir = active_dir.parent / f".previous-{active_dir.name}-{uuid4().hex}"
    os.replace(active_dir, backup_dir)
    try:
        os.replace(staging_dir, active_dir)
        if post_swap_check is not None:
            post_swap_check(active_dir)
    except BaseException:
        # Rollback imediato: restaura o modelo anterior A intacto antes de qualquer limpeza
        if active_dir.exists():
            broken_dir = active_dir.parent / f".broken-{active_dir.name}-{uuid4().hex}"
            try:
                os.replace(active_dir, broken_dir)
                shutil.rmtree(broken_dir, ignore_errors=True)
            except OSError:
                pass
        if not active_dir.exists() and backup_dir.exists():
            try:
                os.replace(backup_dir, active_dir)
            except OSError:
                pass
        raise
    shutil.rmtree(backup_dir, ignore_errors=True)


def recover_interrupted_whisper_swap(
    *,
    model_name: str,
    model_dir: Path | str,
    revision: Optional[str] = None,
    require_checksums: bool = True,
    verify_load: Optional[Callable[[Path], None]] = _default_verify_whisper_load,
) -> Optional[Path]:
    """Recupera offline o último modelo válido caso uma promoção anterior tenha sido interrompida entre renomes."""
    root = Path(model_dir)
    if not root.is_dir():
        return None
    active_dir = root / f"local-{model_name}"
    resolved_rev = resolve_expected_revision(model_name, revision)

    def _is_valid(candidate: Path, *, match_revision: bool) -> bool:
        try:
            validate_local_model_dir(
                candidate,
                expected_model_name=model_name,
                expected_revision=(resolved_rev or None) if match_revision else None,
                require_checksums=require_checksums,
                verify_load=verify_load,
            )
            return True
        except WhisperModelIntegrityError:
            return False

    previous_candidates = sorted(
        (p for p in root.glob(f".previous-local-{model_name}-*") if p.is_dir()),
        key=lambda p: p.stat().st_mtime_ns,
        reverse=True,
    )

    if active_dir.exists() and _is_valid(active_dir, match_revision=bool(resolved_rev)):
        for stale in list(previous_candidates) + list(root.glob(f".staging-{model_name}-*")):
            shutil.rmtree(stale, ignore_errors=True)
        return active_dir

    chosen: Optional[Path] = None
    for match_rev in (True, False) if resolved_rev else (False,):
        for cand in previous_candidates:
            if _is_valid(cand, match_revision=match_rev):
                chosen = cand
                break
        if chosen is not None:
            break

    if chosen is not None:
        corrupt_dir: Optional[Path] = None
        if active_dir.exists():
            corrupt_dir = root / f".corrupt-{active_dir.name}-{uuid4().hex}"
            os.replace(active_dir, corrupt_dir)
        os.replace(chosen, active_dir)
        if corrupt_dir is not None:
            shutil.rmtree(corrupt_dir, ignore_errors=True)
        for stale in previous_candidates:
            if stale != chosen and stale.exists():
                shutil.rmtree(stale, ignore_errors=True)
        for stale_stg in root.glob(f".staging-{model_name}-*"):
            shutil.rmtree(stale_stg, ignore_errors=True)
        return active_dir

    return active_dir if active_dir.exists() else None


def prepare_whisper_model(
    *,
    model_name: str,
    model_dir: Path | str,
    revision: Optional[str] = None,
    allow_download: bool = True,
    strict: bool = False,
    require_checksums: bool = True,
    downloader: Optional[Callable[[Path, str, str], None]] = None,
    verify_load: Optional[Callable[[Path], None]] = _default_verify_whisper_load,
) -> Path:
    """Prepara/atualiza modelo Whisper usando staging isolado, ativação atômica e recuperação pós-queda."""
    root = Path(model_dir)
    root.mkdir(parents=True, exist_ok=True)
    active_dir = root / f"local-{model_name}"
    resolved_rev = resolve_expected_revision(model_name, revision)
    effective_ref = resolved_rev or "main"
    if strict and effective_ref == "main":
        raise WhisperModelIntegrityError(
            f"WHISPER_MODEL='{model_name}' exige revisão HF fixada em modo estrito (sem ref mutável 'main')."
        )

    # 0. Recupera eventual troca interrompida antes de validar offline ou baixar novamente
    recover_interrupted_whisper_swap(
        model_name=model_name,
        model_dir=root,
        revision=revision,
        require_checksums=require_checksums,
        verify_load=verify_load,
    )

    # 1. Reutilização offline segura: se o modelo ativo já satisfaz integralmente os requisitos (inclusive SHA256SUMS quando exigido), retorna imediatamente.
    try:
        validate_local_model_dir(
            active_dir,
            expected_model_name=model_name,
            expected_revision=resolved_rev or None,
            require_checksums=require_checksums,
            verify_load=verify_load,
        )
        return active_dir
    except WhisperModelIntegrityError as offline_exc:
        if not allow_download:
            raise WhisperModelIntegrityError(
                f"Download desabilitado e modelo local '{model_name}' inválido/ausente: {offline_exc}"
            ) from offline_exc

    # 2. Download e validação integral em diretório de staging isolado (nunca escreve no diretório ativo!)
    staging_dir = root / f".staging-{model_name}-{uuid4().hex}"
    staging_dir.mkdir(parents=True, exist_ok=True)
    dl_fn = downloader or _default_download_into_staging
    try:
        dl_fn(staging_dir, model_name, effective_ref)
        write_model_metadata(staging_dir, model_name=model_name, revision=effective_ref)
        validate_local_model_dir(
            staging_dir,
            expected_model_name=model_name,
            expected_revision=effective_ref,
            require_checksums=True,
            verify_load=verify_load,
        )
        # 3. Ativação atômica somente após validação completa do staging (preserva backup até confirmar o novo)
        _atomic_swap_directory(
            staging_dir,
            active_dir,
            post_swap_check=lambda d: validate_local_model_dir(
                d,
                expected_model_name=model_name,
                expected_revision=effective_ref,
                require_checksums=True,
                verify_load=verify_load,
            ),
        )
        return active_dir
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)

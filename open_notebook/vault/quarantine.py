"""Pipeline de quarentena, validação de assinaturas binárias, anti-ZIP bomb e ClamAV."""

from __future__ import annotations

import os
import socket
import struct
import zipfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional, Set, Tuple

from open_notebook.upload_limits import (
    get_clamav_connect_timeout_seconds,
    get_clamav_max_stream_bytes,
    get_clamav_timeout_seconds,
    get_max_upload_size_bytes,
)


class QuarantineStatus(str, Enum):
    RECEIVED = "received"
    AWAITING_VALIDATION = "awaiting_validation"
    AWAITING_ANALYSIS = "awaiting_analysis"
    APPROVED = "approved"
    SUSPICIOUS = "suspicious"
    BLOCKED = "blocked"
    VALIDATION_ERROR = "validation_error"
    PENDING_DELETE = "pending_delete"
    DELETING = "deleting"


class QuarantineSecurityError(ValueError):
    """Arquivo rejeitado por validação de formato, ZIP bomb ou malware."""


class ClamAVScanError(OSError):
    """Análise ClamAV incompleta, recusada, excedeu limites ou foi interrompida."""


ALLOWED_EXTENSIONS: Set[str] = {
    ".pdf",
    ".epub",
    ".mobi",
    ".txt",
    ".md",
    ".markdown",
    ".docx",
    ".html",
    ".htm",
    ".rtf",
    ".odt",
    ".csv",
    ".xlsx",
    ".json",
    ".xml",
    ".mp3",
    ".wav",
    ".m4a",
    ".aac",
    ".flac",
    ".ogg",
    ".mp4",
    ".mkv",
    ".avi",
    ".mov",
    ".webm",
}

FORBIDDEN_EXECUTABLE_MAGIC = (
    b"MZ",  # PE/EXE/DLL
    b"\x7fELF",  # ELF
    b"\xca\xfe\xba\xbe",  # Mach-O
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"#!",  # Script shebang
)


@dataclass
class ScanVerdict:
    status: QuarantineStatus
    detected_mime: str
    engine: str
    reason: str


class ClamAVClient:
    """Cliente leve para clamd via protocolo TCP INSTREAM (porta 3310)."""

    def __init__(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        timeout_seconds: Optional[float] = None,
        connect_timeout_seconds: Optional[float] = None,
    ) -> None:
        self.host = host or os.environ.get("CLAMAV_HOST", "bucketows-clamav")
        self.port = port or int(os.environ.get("CLAMAV_PORT", "3310"))
        self.timeout_seconds = (
            timeout_seconds if timeout_seconds is not None else get_clamav_timeout_seconds()
        )
        self.connect_timeout_seconds = (
            connect_timeout_seconds
            if connect_timeout_seconds is not None
            else min(get_clamav_connect_timeout_seconds(), max(1.0, self.timeout_seconds))
        )

    def _connect(self) -> socket.socket:
        try:
            return socket.create_connection(
                (self.host, self.port), timeout=self.connect_timeout_seconds
            )
        except OSError as exc:
            raise OSError(
                f"ClamAV indisponível em {self.host}:{self.port}: {type(exc).__name__}"
            ) from exc

    @staticmethod
    def _interpret_response(response: str) -> Tuple[bool, str]:
        upper = response.upper()
        if "FOUND" in upper:
            return False, response
        if (
            response.endswith("OK")
            and "ERROR" not in upper
            and "LIMIT EXCEEDED" not in upper
            and "LIMITS.EXCEEDED" not in upper
            and "SIZE LIMIT EXCEEDED" not in upper
        ):
            return True, response
        # Resposta ambígua, erro interno, timeout ou limite excedido: nunca aprovar
        raise ClamAVScanError(
            f"Análise incompleta ou recusada pelo ClamAV: {response or 'sem resposta'}"
        )

    def _send_instream(self, sock: socket.socket, chunks) -> str:
        try:
            sock.settimeout(self.timeout_seconds)
            sock.sendall(b"zINSTREAM\0")
            for chunk in chunks:
                if not chunk:
                    continue
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))
            chunks_resp = []
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                chunks_resp.append(part)
                if b"\0" in part or b"\n" in part:
                    break
        except (socket.timeout, TimeoutError) as exc:
            raise ClamAVScanError(
                "Tempo limite esgotado durante transmissão ou análise no ClamAV."
            ) from exc
        except OSError as exc:
            if isinstance(exc, ClamAVScanError):
                raise
            raise ClamAVScanError(
                f"Falha de comunicação durante análise ClamAV: {type(exc).__name__}"
            ) from exc
        return b"".join(chunks_resp).decode("utf-8", errors="replace").strip("\x00\r\n ")

    def scan_bytes(self, data: bytes) -> Tuple[bool, str]:
        """Retorna (is_clean, detalhe). Lança OSError se ClamAV estiver inacessível ou falhar."""
        max_stream = get_clamav_max_stream_bytes()
        if len(data) > max_stream:
            raise ClamAVScanError(
                "Tamanho do arquivo excede o stream máximo configurado para o ClamAV."
            )
        sock = self._connect()
        with sock:
            chunk_size = 1024 * 1024
            response = self._send_instream(
                sock,
                (data[offset : offset + chunk_size] for offset in range(0, len(data), chunk_size)),
            )
        return self._interpret_response(response)

    def scan_file(self, file_path: Path, chunk_size: int = 1024 * 1024) -> Tuple[bool, str]:
        """Transmite arquivo diretamente do disco para clamd via INSTREAM sem carregar inteiro na RAM."""
        max_stream = get_clamav_max_stream_bytes()
        size = file_path.stat().st_size
        if size > max_stream:
            raise ClamAVScanError(
                f"Arquivo de {size} bytes excede o stream máximo configurado para o ClamAV ({max_stream} bytes)."
            )
        if chunk_size <= 0 or chunk_size > 16 * 1024 * 1024:
            chunk_size = 1024 * 1024

        sock = self._connect()
        with sock:
            def _iter_chunks():
                with open(file_path, "rb") as fh:
                    while True:
                        chunk = fh.read(chunk_size)
                        if not chunk:
                            break
                        yield chunk

            response = self._send_instream(sock, _iter_chunks())
        return self._interpret_response(response)

    def ping_and_version(self) -> Tuple[bool, str]:
        """Verifica disponibilidade do clamd e versão das assinaturas."""
        sock = self._connect()
        with sock:
            try:
                sock.settimeout(min(5.0, self.timeout_seconds))
                sock.sendall(b"zVERSION\0")
                raw = sock.recv(4096).decode("utf-8", errors="replace").strip("\x00\r\n ")
            except OSError as exc:
                raise OSError(f"Falha ao consultar versão do ClamAV: {type(exc).__name__}") from exc
        return bool(raw), raw


def inspect_magic_and_mime(ext: str, header: bytes, content: bytes) -> str:
    """Valida assinatura binária real compatível com a extensão declarada."""
    for bad_magic in FORBIDDEN_EXECUTABLE_MAGIC:
        if header.startswith(bad_magic) and ext not in {".txt", ".md", ".markdown"}:
            raise QuarantineSecurityError(
                "Arquivo executável ou script não permitido pelo BucketOWS."
            )

    if ext == ".pdf":
        if not header.startswith(b"%PDF-"):
            raise QuarantineSecurityError("Assinatura binária inválida para PDF.")
        return "application/pdf"

    if ext in {".docx", ".xlsx", ".odt", ".epub"}:
        if not header.startswith(b"PK\x03\x04"):
            raise QuarantineSecurityError(f"Assinatura ZIP inválida para {ext}.")
        return {
            ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ".odt": "application/vnd.oasis.opendocument.text",
            ".epub": "application/epub+zip",
        }[ext]

    if ext == ".mobi":
        # Cabeçalho PalmDOC/MOBI contém identificador BOOKMOBI no offset 60..68
        if len(content) < 68 or content[60:68] != b"BOOKMOBI":
            raise QuarantineSecurityError("Assinatura binária inválida para arquivo MOBI.")
        return "application/x-mobipocket-ebook"

    if ext == ".rtf":
        if not header.startswith(b"{\\rtf"):
            raise QuarantineSecurityError("Assinatura inválida para RTF.")
        return "application/rtf"

    if ext == ".wav":
        if not (header.startswith(b"RIFF") and b"WAVE" in header[:16]):
            raise QuarantineSecurityError("Assinatura inválida para WAV.")
        return "audio/wav"

    if ext == ".flac":
        if not header.startswith(b"fLaC"):
            raise QuarantineSecurityError("Assinatura inválida para FLAC.")
        return "audio/flac"

    if ext == ".ogg":
        if not header.startswith(b"OggS"):
            raise QuarantineSecurityError("Assinatura inválida para OGG.")
        return "audio/ogg"

    if ext in {".mp3", ".aac", ".m4a", ".mp4", ".mov"}:
        if ext == ".mp3" and not (
            header.startswith(b"ID3") or (len(header) >= 2 and header[0] == 0xFF and (header[1] & 0xE0) == 0xE0)
        ):
            raise QuarantineSecurityError("Assinatura inválida para MP3.")
        if ext in {".m4a", ".mp4", ".mov"} and b"ftyp" not in header[:32]:
            raise QuarantineSecurityError(f"Contêiner MP4/QuickTime inválido para {ext}.")
        return "audio/mpeg" if ext == ".mp3" else "video/mp4"

    if ext in {".mkv", ".webm"}:
        if not header.startswith(b"\x1a\x45\xdf\xa3"):
            raise QuarantineSecurityError(f"Assinatura EBML inválida para {ext}.")
        return "video/webm" if ext == ".webm" else "video/x-matroska"

    if ext == ".avi":
        if not (header.startswith(b"RIFF") and b"AVI " in header[:16]):
            raise QuarantineSecurityError("Assinatura inválida para AVI.")
        return "video/x-msvideo"

    # Formatos textuais: rejeita presença de bytes NUL (arquivo binário disfarçado)
    if b"\x00" in content[:4096]:
        raise QuarantineSecurityError(
            f"Conteúdo binário detectado em arquivo textual '{ext}'."
        )
    return "text/plain"


def validate_zip_container(
    file_path: Path,
    *,
    max_entries: int = 5000,
    max_uncompressed_bytes: int = 512 * 1024 * 1024,
    max_ratio: float = 100.0,
) -> None:
    """Proteção contra ZIP bombs, path traversal interno e symlinks em DOCX/EPUB/XLSX/ODT."""
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_entries:
                raise QuarantineSecurityError("Arquivo compactado excede o limite de entradas.")
            total_uncompressed = 0
            for info in infos:
                if ".." in Path(info.filename).parts or info.filename.startswith(("/", "\\")):
                    raise QuarantineSecurityError(
                        "Path traversal detectado dentro do arquivo compactado."
                    )
                # Verifica bit de symlink POSIX (0o120000)
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    raise QuarantineSecurityError(
                        "Link simbólico proibido dentro do arquivo compactado."
                    )
                total_uncompressed += info.file_size
                if total_uncompressed > max_uncompressed_bytes:
                    raise QuarantineSecurityError(
                        "Expansão total excede o limite seguro (possível ZIP bomb)."
                    )
                if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
                    raise QuarantineSecurityError(
                        "Taxa de compressão anômala detectada (possível ZIP bomb)."
                    )
    except zipfile.BadZipFile as exc:
        raise QuarantineSecurityError("Arquivo compactado corrompido ou inválido.") from exc


class QuarantinePipeline:
    """Orquestrador de quarentena antes da disponibilização para processamento (Seção 32)."""

    def __init__(
        self,
        *,
        clamav: Optional[ClamAVClient] = None,
        clamav_required: Optional[bool] = None,
        max_upload_bytes: Optional[int] = None,
    ) -> None:
        self.clamav = clamav or ClamAVClient()
        if clamav_required is None:
            self.clamav_required = (
                os.environ.get("CLAMAV_REQUIRED", "true").strip().lower() == "true"
            )
        else:
            self.clamav_required = clamav_required
        if max_upload_bytes is None:
            self.max_upload_bytes = get_max_upload_size_bytes()
        else:
            self.max_upload_bytes = max_upload_bytes

    def validate_and_scan(self, *, filename: str, file_path: Path) -> ScanVerdict:
        safe_name = os.path.basename(filename or "").strip()
        if not safe_name or "\x00" in safe_name:
            raise QuarantineSecurityError("Nome de arquivo inválido.")
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise QuarantineSecurityError(f"Extensão '{ext}' não permitida.")

        file_size = file_path.stat().st_size
        if file_size <= 0:
            raise QuarantineSecurityError("Arquivo enviado está vazio.")
        if file_size > self.max_upload_bytes:
            raise QuarantineSecurityError("Arquivo excede o tamanho máximo permitido.")

        with open(file_path, "rb") as fh:
            head = fh.read(4096)

        mime = inspect_magic_and_mime(ext, head[:64], head)
        if ext in {".docx", ".xlsx", ".odt", ".epub"}:
            validate_zip_container(file_path)

        # Análise antivírus ClamAV obrigatória em streaming direto do disco (DEC-040)
        try:
            clean, detail = self.clamav.scan_file(file_path)
        except ClamAVScanError as exc:
            # Limite interno excedido, timeout, resposta ambígua ou análise interrompida:
            # nunca aprovar, mesmo quando o ClamAV opcional estiver habilitado apenas em dev.
            return ScanVerdict(
                status=QuarantineStatus.AWAITING_ANALYSIS,
                detected_mime=mime,
                engine="clamav",
                reason=f"Análise antivírus incompleta ou recusada; arquivo retido em quarentena ({exc}).",
            )
        except OSError as exc:
            if self.clamav_required:
                return ScanVerdict(
                    status=QuarantineStatus.AWAITING_ANALYSIS,
                    detected_mime=mime,
                    engine="clamav",
                    reason=f"ClamAV indisponível ({type(exc).__name__}); arquivo retido em quarentena.",
                )
            return ScanVerdict(
                status=QuarantineStatus.APPROVED,
                detected_mime=mime,
                engine="structural_only",
                reason="Aprovado por validação estrutural (ClamAV opcional em ambiente dev).",
            )

        if not clean:
            return ScanVerdict(
                status=QuarantineStatus.SUSPICIOUS,
                detected_mime=mime,
                engine="clamav",
                reason=f"Ameaça detectada pelo antivírus: {detail}",
            )

        return ScanVerdict(
            status=QuarantineStatus.APPROVED,
            detected_mime=mime,
            engine="clamav",
            reason="Arquivo verificado e aprovado pela quarentena.",
        )

"""Extratores determinísticos de documentos com preservação de página, capítulo e seção."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from bs4 import BeautifulSoup
from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException


class ExtractionError(RuntimeError):
    """Erro durante extração segura de conteúdo."""


class DRMProtectedError(ExtractionError):
    """Arquivo protegido por DRM; remoção de DRM é proibida."""


@dataclass
class ExtractedSegment:
    order: int
    content: str
    page_number: Optional[int] = None
    chapter: Optional[str] = None
    section: Optional[str] = None
    start_ms: Optional[int] = None
    end_ms: Optional[int] = None


def _clean_text(text: str) -> str:
    return re.sub(r"\n{3,}", "\n\n", text.replace("\r\n", "\n").replace("\r", "\n")).strip()


def extract_pdf(file_path: Path, *, allow_ocr: bool = True) -> List[ExtractedSegment]:
    import pdfplumber

    segments: List[ExtractedSegment] = []
    with pdfplumber.open(str(file_path)) as pdf:
        for idx, page in enumerate(pdf.pages, start=1):
            text = _clean_text(page.extract_text() or "")
            if not text and allow_ocr:
                text = _try_ocr_pdf_page(file_path, idx - 1)
            if text:
                segments.append(
                    ExtractedSegment(
                        order=len(segments),
                        content=text,
                        page_number=idx,
                    )
                )
    return segments


def _try_ocr_pdf_page(file_path: Path, page_index: int) -> str:
    """Executa OCR local (PT/EN) se pytesseract e pypdfium2/tesseract estiverem presentes."""
    try:
        import pypdfium2 as pdfium
        import pytesseract
    except ImportError:
        return ""
    if not shutil.which("tesseract"):
        return ""
    doc = pdfium.PdfDocument(str(file_path))
    try:
        page = doc[page_index]
        bitmap = page.render(scale=2.0)
        pil_image = bitmap.to_pil()
        text = pytesseract.image_to_string(pil_image, lang="por+eng")
        return _clean_text(text)
    except Exception:
        return ""
    finally:
        doc.close()


def extract_docx(file_path: Path) -> List[ExtractedSegment]:
    import docx

    doc = docx.Document(str(file_path))
    segments: List[ExtractedSegment] = []
    current_section: Optional[str] = None
    buffer: List[str] = []

    def _flush() -> None:
        if buffer:
            text = _clean_text("\n".join(buffer))
            if text:
                segments.append(
                    ExtractedSegment(
                        order=len(segments),
                        content=text,
                        section=current_section,
                    )
                )
            buffer.clear()

    for para in doc.paragraphs:
        txt = para.text.strip()
        if not txt:
            continue
        style_name = (para.style.name or "").lower() if para.style else ""
        if "heading" in style_name or "título" in style_name:
            _flush()
            current_section = txt
        buffer.append(txt)

    for table in doc.tables:
        rows = [" | ".join(cell.text.strip() for cell in row.cells) for row in table.rows]
        if rows:
            buffer.append("\n".join(rows))
    _flush()
    return segments


def extract_epub(file_path: Path) -> List[ExtractedSegment]:
    segments: List[ExtractedSegment] = []
    with zipfile.ZipFile(file_path, "r") as zf:
        names = [
            n
            for n in zf.namelist()
            if n.lower().endswith((".xhtml", ".html", ".htm"))
            and "nav" not in Path(n).name.lower()
        ]
        for idx, name in enumerate(sorted(names), start=1):
            raw = zf.read(name).decode("utf-8", errors="replace")
            soup = BeautifulSoup(raw, "html.parser")
            for tag in soup(["script", "style"]):
                tag.decompose()
            heading = soup.find(["h1", "h2", "h3"])
            chapter_title = heading.get_text(strip=True) if heading else f"Capítulo {idx}"
            text = _clean_text(soup.get_text("\n"))
            if text:
                segments.append(
                    ExtractedSegment(
                        order=len(segments),
                        content=text,
                        chapter=chapter_title,
                    )
                )
    return segments


def _check_mobi_drm(file_path: Path) -> None:
    """Detecta indícios básicos de DRM em MOBI/PalmDOC sem tentar contornar DRM."""
    raw = file_path.read_bytes()
    if len(raw) < 96 or raw[60:68] != b"BOOKMOBI":
        raise ExtractionError("Arquivo MOBI inválido ou cabeçalho ausente.")
    # Encryption type nos bytes 12..14 do registro 0 (após cabeçalho PalmDB)
    num_records = int.from_bytes(raw[76:78], "big")
    if num_records > 0 and len(raw) >= 86:
        rec0_offset = int.from_bytes(raw[78:82], "big")
        if rec0_offset + 14 <= len(raw):
            encryption_type = int.from_bytes(raw[rec0_offset + 12 : rec0_offset + 14], "big")
            if encryption_type != 0:
                raise DRMProtectedError(
                    "Arquivo MOBI protegido por DRM; remoção ou quebra de DRM é proibida."
                )


def extract_mobi(file_path: Path, *, timeout_seconds: int = 120) -> List[ExtractedSegment]:
    _check_mobi_drm(file_path)
    converter = shutil.which("ebook-convert")
    if not converter:
        raise ExtractionError(
            "Conversor Calibre (ebook-convert) indisponível neste ambiente para processar MOBI."
        )
    with tempfile.TemporaryDirectory(prefix="bucketows_mobi_") as tmpdir:
        out_epub = Path(tmpdir) / "converted.epub"
        proc = subprocess.run(
            [converter, str(file_path), str(out_epub)],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            shell=False,
            check=False,
        )
        if proc.returncode != 0 or not out_epub.exists():
            raise ExtractionError("Falha ao converter arquivo MOBI sem DRM.")
        return extract_epub(out_epub)


def extract_html(file_path: Path) -> List[ExtractedSegment]:
    raw = file_path.read_text(encoding="utf-8", errors="replace")
    soup = BeautifulSoup(raw, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    title_tag = soup.find("title")
    section = title_tag.get_text(strip=True) if title_tag else None
    text = _clean_text(soup.get_text("\n"))
    return [ExtractedSegment(order=0, content=text, section=section)] if text else []


def extract_xlsx(file_path: Path) -> List[ExtractedSegment]:
    import openpyxl

    wb = openpyxl.load_workbook(str(file_path), read_only=True, data_only=True)
    segments: List[ExtractedSegment] = []
    try:
        for sheet in wb.sheetnames:
            ws = wb[sheet]
            lines = []
            for row in ws.iter_rows(values_only=True):
                vals = ["" if v is None else str(v) for v in row]
                if any(v.strip() for v in vals):
                    lines.append(" | ".join(vals))
            if lines:
                segments.append(
                    ExtractedSegment(
                        order=len(segments),
                        content="\n".join(lines),
                        section=sheet,
                    )
                )
    finally:
        wb.close()
    return segments


def extract_odt(file_path: Path) -> List[ExtractedSegment]:
    from odf import teletype
    from odf.opendocument import load
    from odf.text import P

    doc = load(str(file_path))
    paras = [teletype.extractText(p).strip() for p in doc.getElementsByType(P)]
    text = _clean_text("\n".join(p for p in paras if p))
    return [ExtractedSegment(order=0, content=text)] if text else []


def extract_rtf(file_path: Path) -> List[ExtractedSegment]:
    raw = file_path.read_text(encoding="latin-1", errors="replace")
    # Remoção básica determinística de grupos e palavras de controle RTF
    stripped = re.sub(r"\{\\[^{}]*\}", "", raw)
    stripped = re.sub(r"\\[a-zA-Z]+\d* ?", "", stripped)
    stripped = stripped.replace("{", "").replace("}", "")
    text = _clean_text(stripped)
    return [ExtractedSegment(order=0, content=text)] if text else []


def extract_document(file_path: Path, fmt: str, *, allow_ocr: bool = True) -> List[ExtractedSegment]:
    """Despacha extração segura de acordo com o formato validado do documento."""
    ext = fmt.lower().lstrip(".")
    if ext == "pdf":
        return extract_pdf(file_path, allow_ocr=allow_ocr)
    if ext == "docx":
        return extract_docx(file_path)
    if ext == "epub":
        return extract_epub(file_path)
    if ext == "mobi":
        return extract_mobi(file_path)
    if ext in ("html", "htm"):
        return extract_html(file_path)
    if ext == "xlsx":
        return extract_xlsx(file_path)
    if ext == "odt":
        return extract_odt(file_path)
    if ext == "rtf":
        return extract_rtf(file_path)
    if ext in ("txt", "md", "markdown"):
        text = _clean_text(file_path.read_text(encoding="utf-8", errors="replace"))
        return [ExtractedSegment(order=0, content=text)] if text else []
    if ext == "csv":
        raw = file_path.read_text(encoding="utf-8", errors="replace")
        reader = csv.reader(io.StringIO(raw))
        lines = [" | ".join(row) for row in reader if any(c.strip() for c in row)]
        text = _clean_text("\n".join(lines))
        return [ExtractedSegment(order=0, content=text)] if text else []
    if ext == "json":
        obj = json.loads(file_path.read_text(encoding="utf-8"))
        text = json.dumps(obj, indent=2, ensure_ascii=False)
        return [ExtractedSegment(order=0, content=text)]
    if ext == "xml":
        max_xml_bytes = int(os.environ.get("MAX_XML_EXTRACT_BYTES", str(20 * 1024 * 1024)))
        if file_path.stat().st_size > max_xml_bytes:
            raise ExtractionError(
                f"Arquivo XML excede o limite de segurança para extração ({max_xml_bytes} bytes)."
            )
        # Parser XML seguro via defusedxml para bloquear XXE e entity expansion
        try:
            tree = ET.fromstring(file_path.read_text(encoding="utf-8", errors="replace"))
        except (DefusedXmlException, ET.ParseError, ValueError) as exc:
            raise ExtractionError(f"XML inválido ou bloqueado por segurança ({type(exc).__name__}).") from exc
        lines = [t.strip() for t in tree.itertext() if t and t.strip()]
        text = _clean_text("\n".join(lines))
        return [ExtractedSegment(order=0, content=text)] if text else []
    raise ExtractionError(f"Formato '{ext}' não suportado pelo extrator de documentos.")

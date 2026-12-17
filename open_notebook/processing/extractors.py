"""Extratores determinísticos de documentos com preservação de página, capítulo e seção."""

from __future__ import annotations

import codecs
import csv
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterator, List, Optional

from bs4 import BeautifulSoup
from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

STREAM_READ_CHUNK_BYTES = 1024 * 1024
STREAM_SEGMENT_MAX_CHARS = 256 * 1024
MAX_JSON_EXTRACT_BYTES = 256 * 1024 * 1024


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
    """Detecta indícios básicos de DRM em MOBI/PalmDOC sem carregar o arquivo inteiro."""
    with open(file_path, "rb") as fh:
        header = fh.read(96)
        if len(header) < 96 or header[60:68] != b"BOOKMOBI":
            raise ExtractionError("Arquivo MOBI inválido ou cabeçalho ausente.")
        num_records = int.from_bytes(header[76:78], "big")
        if num_records > 0 and len(header) >= 86:
            rec0_offset = int.from_bytes(header[78:82], "big")
            if rec0_offset >= 0:
                fh.seek(rec0_offset)
                rec0 = fh.read(16)
                if len(rec0) >= 14:
                    encryption_type = int.from_bytes(rec0[12:14], "big")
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


def _iter_text_chunks(
    file_path: Path,
    *,
    encoding: str = "utf-8",
    chunk_bytes: int = STREAM_READ_CHUNK_BYTES,
) -> Iterator[str]:
    decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
    with open(file_path, "rb") as fh:
        while True:
            raw = fh.read(chunk_bytes)
            if not raw:
                break
            text = decoder.decode(raw)
            if text:
                yield text
        tail = decoder.decode(b"", final=True)
        if tail:
            yield tail


def _segments_from_text_stream(
    chunks: Iterator[str],
    *,
    section: Optional[str] = None,
    max_chars: int = STREAM_SEGMENT_MAX_CHARS,
) -> List[ExtractedSegment]:
    segments: List[ExtractedSegment] = []
    buffer: List[str] = []
    buffered_chars = 0
    for chunk in chunks:
        buffer.append(chunk)
        buffered_chars += len(chunk)
        if buffered_chars >= max_chars:
            text = _clean_text("".join(buffer))
            if text:
                segments.append(
                    ExtractedSegment(
                        order=len(segments),
                        content=text,
                        section=section,
                    )
                )
            buffer = []
            buffered_chars = 0
    if buffer:
        text = _clean_text("".join(buffer))
        if text:
            segments.append(
                ExtractedSegment(
                    order=len(segments),
                    content=text,
                    section=section,
                )
            )
    return segments


class _StreamingHTMLTextParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self.title_parts: List[str] = []
        self.text_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        tag_name = tag.lower()
        if tag_name in ("script", "style", "noscript"):
            self._skip_depth += 1
        elif tag_name == "title" and self._skip_depth == 0:
            self._in_title = True
        elif tag_name in ("p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "section", "article"):
            if self._skip_depth == 0:
                self.text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag_name = tag.lower()
        if tag_name in ("script", "style", "noscript") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag_name == "title":
            self._in_title = False
        elif tag_name in ("p", "div", "li", "tr", "h1", "h2", "h3", "h4", "section", "article"):
            if self._skip_depth == 0:
                self.text_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
        self.text_parts.append(data)


def extract_html(file_path: Path) -> List[ExtractedSegment]:
    parser = _StreamingHTMLTextParser()
    segments: List[ExtractedSegment] = []
    buffer: List[str] = []
    buffered_chars = 0
    section: Optional[str] = None
    for chunk in _iter_text_chunks(file_path):
        parser.feed(chunk)
        if not section and parser.title_parts:
            section = _clean_text(" ".join(parser.title_parts)) or None
        if parser.text_parts:
            joined = "".join(parser.text_parts)
            parser.text_parts = []
            buffer.append(joined)
            buffered_chars += len(joined)
        if buffered_chars >= STREAM_SEGMENT_MAX_CHARS:
            text = _clean_text("".join(buffer))
            if text:
                segments.append(
                    ExtractedSegment(
                        order=len(segments),
                        content=text,
                        section=section,
                    )
                )
            buffer = []
            buffered_chars = 0
    parser.close()
    if not section and parser.title_parts:
        section = _clean_text(" ".join(parser.title_parts)) or None
    if parser.text_parts:
        buffer.append("".join(parser.text_parts))
    if buffer:
        text = _clean_text("".join(buffer))
        if text:
            segments.append(
                ExtractedSegment(
                    order=len(segments),
                    content=text,
                    section=section,
                )
            )
    return segments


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
    segments: List[ExtractedSegment] = []
    buffer: List[str] = []
    buffered_chars = 0
    for raw in _iter_text_chunks(file_path, encoding="latin-1"):
        stripped = re.sub(r"\{\\[^{}]*\}", "", raw)
        stripped = re.sub(r"\\[a-zA-Z]+\d* ?", "", stripped)
        stripped = stripped.replace("{", "").replace("}", "")
        buffer.append(stripped)
        buffered_chars += len(stripped)
        if buffered_chars >= STREAM_SEGMENT_MAX_CHARS:
            text = _clean_text("".join(buffer))
            if text:
                segments.append(ExtractedSegment(order=len(segments), content=text))
            buffer = []
            buffered_chars = 0
    if buffer:
        text = _clean_text("".join(buffer))
        if text:
            segments.append(ExtractedSegment(order=len(segments), content=text))
    return segments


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
        return _segments_from_text_stream(_iter_text_chunks(file_path))
    if ext == "csv":
        segments: List[ExtractedSegment] = []
        buffer: List[str] = []
        buffered_chars = 0
        with open(file_path, "r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.reader(fh)
            for row in reader:
                if not any(c.strip() for c in row):
                    continue
                line = " | ".join(row)
                buffer.append(line)
                buffered_chars += len(line) + 1
                if buffered_chars >= STREAM_SEGMENT_MAX_CHARS:
                    text = _clean_text("\n".join(buffer))
                    if text:
                        segments.append(ExtractedSegment(order=len(segments), content=text))
                    buffer = []
                    buffered_chars = 0
        if buffer:
            text = _clean_text("\n".join(buffer))
            if text:
                segments.append(ExtractedSegment(order=len(segments), content=text))
        return segments
    if ext == "json":
        if file_path.stat().st_size > MAX_JSON_EXTRACT_BYTES:
            raise ExtractionError(
                "Arquivo JSON excede o limite de extração segura "
                f"({MAX_JSON_EXTRACT_BYTES} bytes) para evitar consumo excessivo de RAM."
            )
        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            obj = json.load(fh)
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

"""Bounded, bomb-safe text extractors for Level 2 PDF (.pdf), Word (.docx), and plain UTF-8 files."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from docx import Document as DocxDocument
from docx.oxml.table import CT_Tbl
from docx.oxml.text.paragraph import CT_P
from docx.table import Table
from docx.text.paragraph import Paragraph
from pypdf import PdfReader

_BINARY_MAGIC_PREFIXES = (
    b"%PDF-",
    b"\x89PNG\r\n\x1a\n",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"\xff\xd8\xff",
    b"\x7fELF",
    b"MZ",
)
_OLE2_LEGACY_DOC_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

_MAX_DOCX_ARCHIVE_ENTRIES = 500
_MAX_DOCX_UNCOMPRESSED_BYTES = 10 * 1024 * 1024


class DocumentExtractionError(ValueError):
    """Raised when uploaded file bytes are corrupt, unsafe, unsupported, or lack text."""


def _validate_docx_archive(raw_bytes: bytes, max_extracted_bytes: int) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except zipfile.BadZipFile as exc:
        raise DocumentExtractionError("Uploaded .docx file is corrupt or not a valid ZIP archive.") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > _MAX_DOCX_ARCHIVE_ENTRIES:
            raise DocumentExtractionError("Uploaded .docx archive exceeds maximum entry limit.")

        total_uncompressed = sum(max(0, info.file_size) for info in infos)
        if total_uncompressed > max(_MAX_DOCX_UNCOMPRESSED_BYTES, max_extracted_bytes * 4):
            raise DocumentExtractionError("Uploaded .docx archive exceeds decompressed safety limit.")

        names = {info.filename for info in infos}
        if "word/document.xml" not in names:
            raise DocumentExtractionError("Uploaded archive is not a valid Word (.docx) document.")

        for info in infos:
            if info.filename.endswith(".xml"):
                with zf.open(info.filename) as member:
                    xml_head = member.read(4096).upper()
                if b"<!DOCTYPE" in xml_head or b"<!ENTITY" in xml_head:
                    raise DocumentExtractionError("Disallowed XML DTD/entity declaration in .docx document.")


def _extract_pdf_text(raw_bytes: bytes, *, max_pages: int, max_extracted_bytes: int) -> str:
    if not raw_bytes.startswith(b"%PDF-"):
        raise DocumentExtractionError("Uploaded PDF lacks a valid %PDF- header.")

    try:
        reader = PdfReader(io.BytesIO(raw_bytes), strict=False)
        if reader.is_encrypted:
            raise DocumentExtractionError("Password-protected or encrypted PDFs are not supported.")
        if len(reader.pages) > max_pages:
            raise DocumentExtractionError(f"PDF exceeds maximum allowed page limit ({max_pages} pages).")

        parts: list[str] = []
        total_bytes = 0
        for page_num, page in enumerate(reader.pages, start=1):
            page_text = (page.extract_text() or "").replace("\x00", "").strip()
            if not page_text:
                continue
            section = f"## Page {page_num}\n\n{page_text}"
            total_bytes += len(section.encode("utf-8"))
            if total_bytes > max_extracted_bytes:
                raise DocumentExtractionError(
                    f"Extracted PDF text exceeds maximum limit ({max_extracted_bytes} bytes)."
                )
            parts.append(section)
    except DocumentExtractionError:
        raise
    except Exception as exc:
        raise DocumentExtractionError("Malformed or unreadable PDF document.") from exc

    extracted = "\n\n".join(parts).strip()
    if not extracted:
        raise DocumentExtractionError(
            "PDF contains no extractable UTF-8 text (scanned/image-only PDFs require OCR first)."
        )
    return extracted


def _extract_docx_text(raw_bytes: bytes, *, max_extracted_bytes: int) -> str:
    if not raw_bytes.startswith(b"PK\x03\x04"):
        raise DocumentExtractionError("Uploaded .docx file lacks a valid OOXML archive header.")

    _validate_docx_archive(raw_bytes, max_extracted_bytes=max_extracted_bytes)

    try:
        doc = DocxDocument(io.BytesIO(raw_bytes))
    except Exception as exc:
        raise DocumentExtractionError("Malformed or unreadable .docx Word document.") from exc

    lines: list[str] = []
    total_bytes = 0

    for child in doc.element.body.iterchildren():
        block_text = ""
        if isinstance(child, CT_P):
            para = Paragraph(child, doc)
            text = para.text.replace("\x00", "").strip()
            if text:
                style_name = (para.style.name if para.style else "") or ""
                if style_name.startswith("Heading "):
                    level_raw = style_name.removeprefix("Heading ").strip()
                    level = int(level_raw) if level_raw.isdigit() else 2
                    hashes = "#" * min(6, max(1, level))
                    block_text = f"{hashes} {text}"
                else:
                    block_text = text
        elif isinstance(child, CT_Tbl):
            tbl = Table(child, doc)
            row_lines = []
            for row in tbl.rows:
                cells = [c.text.replace("\x00", "").strip().replace("\n", " ") for c in row.cells]
                if any(cells):
                    row_lines.append(" | ".join(cells))
            if row_lines:
                block_text = "\n".join(row_lines)

        if not block_text:
            continue
        total_bytes += len(block_text.encode("utf-8"))
        if total_bytes > max_extracted_bytes:
            raise DocumentExtractionError(
                f"Extracted .docx text exceeds maximum limit ({max_extracted_bytes} bytes)."
            )
        lines.append(block_text)

    extracted = "\n\n".join(lines).strip()
    if not extracted:
        raise DocumentExtractionError("Uploaded .docx file contains no extractable text.")
    return extracted


def extract_document_text(
    raw_bytes: bytes,
    filename: str | None,
    content_type: str | None = None,
    *,
    max_pdf_pages: int = 100,
    max_extracted_bytes: int = 2_097_152,
) -> str:
    """Extract clean UTF-8/Markdown text from UTF-8 text, PDF, or Word (.docx) uploads."""
    ext = Path(filename or "").suffix.lower()
    ctype = (content_type or "").split(";")[0].strip().lower()

    if ext == ".doc" or raw_bytes.startswith(_OLE2_LEGACY_DOC_MAGIC):
        raise DocumentExtractionError(
            "Legacy binary .doc files are unsupported; convert to .docx, PDF, or Markdown."
        )

    if ext == ".pdf" or ctype == "application/pdf":
        return _extract_pdf_text(
            raw_bytes,
            max_pages=max_pdf_pages,
            max_extracted_bytes=max_extracted_bytes,
        )

    if (
        ext == ".docx"
        or ctype == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    ):
        return _extract_docx_text(raw_bytes, max_extracted_bytes=max_extracted_bytes)

    if b"\x00" in raw_bytes or any(raw_bytes.startswith(sig) for sig in _BINARY_MAGIC_PREFIXES):
        raise DocumentExtractionError(
            "Unsupported binary format; upload UTF-8 text/Markdown, PDF (.pdf), or Word (.docx)."
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DocumentExtractionError("Uploaded file is not valid UTF-8 text.") from exc

    if not text.strip():
        raise DocumentExtractionError("Uploaded text document is empty.")
    return text

"""Bounded, bomb-safe, hidden-text-hardened extractors for UTF-8, PDF (.pdf), and Word (.docx)."""

from __future__ import annotations

import contextlib
import io
import math
import re
import time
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
_XML_READ_CHUNK_BYTES = 65_536

_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")


class DocumentExtractionError(ValueError):
    """Raised when uploaded file bytes are corrupt, unsafe, unsupported, or lack visible text."""


def _validate_docx_archive(
    raw_bytes: bytes,
    max_extracted_bytes: int,
    *,
    max_docx_elements: int = 15_000,
    deadline: float | None = None,
) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except zipfile.BadZipFile as exc:
        raise DocumentExtractionError(
            "Uploaded .docx file is corrupt or not a valid ZIP archive."
        ) from exc

    uncompressed_cap = max(_MAX_DOCX_UNCOMPRESSED_BYTES, max_extracted_bytes * 4)
    with zf:
        infos = zf.infolist()
        if len(infos) > _MAX_DOCX_ARCHIVE_ENTRIES:
            raise DocumentExtractionError("Uploaded .docx archive exceeds maximum entry limit.")

        if sum(max(0, info.file_size) for info in infos) > uncompressed_cap:
            raise DocumentExtractionError(
                "Uploaded .docx archive exceeds decompressed safety limit."
            )

        names = {info.filename for info in infos}
        if "word/document.xml" not in names:
            raise DocumentExtractionError("Uploaded archive is not a valid Word (.docx) document.")

        actual_total_bytes = 0
        doc_element_count = 0
        for info in infos:
            if deadline is not None and time.monotonic() > deadline:
                raise DocumentExtractionError("Word (.docx) inspection exceeded extraction time budget.")
            if not info.filename.endswith(".xml"):
                continue

            is_main_doc = info.filename == "word/document.xml"
            overlap = b""
            with zf.open(info.filename) as member:
                while True:
                    if deadline is not None and time.monotonic() > deadline:
                        raise DocumentExtractionError(
                            "Word (.docx) inspection exceeded extraction time budget."
                        )
                    chunk = member.read(_XML_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    actual_total_bytes += len(chunk)
                    if actual_total_bytes > uncompressed_cap:
                        raise DocumentExtractionError(
                            "Uploaded .docx archive exceeds actual decompressed byte limit."
                        )
                    window = overlap + chunk
                    upper_window = window.upper()
                    if b"<!DOCTYPE" in upper_window or b"<!ENTITY" in upper_window:
                        raise DocumentExtractionError(
                            "Disallowed XML DTD/entity declaration in .docx document."
                        )
                    if is_main_doc:
                        doc_element_count += (
                            window.count(b"<w:p>")
                            + window.count(b"<w:p ")
                            + window.count(b"<w:tr>")
                            + window.count(b"<w:tr ")
                        )
                        if doc_element_count > max_docx_elements:
                            raise DocumentExtractionError(
                                f"Word (.docx) document exceeds element limit ({max_docx_elements} blocks)."
                            )
                    overlap = window[-32:]


def _iter_pdf_content_streams(page) -> list[bytes]:
    contents = page.get_contents()
    if contents is None:
        return []
    if hasattr(contents, "get_data"):
        return [bytes(contents.get_data())]
    out: list[bytes] = []
    for item in contents:
        obj = item.get_object() if hasattr(item, "get_object") else item
        if hasattr(obj, "get_data"):
            out.append(bytes(obj.get_data()))
    return out


def _extract_pdf_text(
    raw_bytes: bytes,
    *,
    max_pages: int,
    max_extracted_bytes: int,
    max_pdf_text_ops: int = 25_000,
    max_extract_seconds: float = 3.0,
) -> str:
    if not raw_bytes.startswith(b"%PDF-"):
        raise DocumentExtractionError("Uploaded PDF lacks a valid %PDF- header.")

    deadline = time.monotonic() + max(0.2, max_extract_seconds)
    raw_stream_cap = max(4_194_304, max_extracted_bytes * 2)

    try:
        reader = PdfReader(io.BytesIO(raw_bytes), strict=False)
        if reader.is_encrypted:
            raise DocumentExtractionError("Password-protected or encrypted PDFs are not supported.")
        if len(reader.pages) > max_pages:
            raise DocumentExtractionError(
                f"PDF exceeds maximum allowed page limit ({max_pages} pages)."
            )

        total_stream_bytes = 0
        total_raw_ops = 0
        for page in reader.pages:
            if time.monotonic() > deadline:
                raise DocumentExtractionError(
                    f"PDF text extraction exceeded time budget ({max_extract_seconds:.1f}s)."
                )
            for sdata in _iter_pdf_content_streams(page):
                total_stream_bytes += len(sdata)
                if total_stream_bytes > raw_stream_cap:
                    raise DocumentExtractionError(
                        "PDF content stream exceeds decompressed safety ceiling."
                    )
                total_raw_ops += sdata.count(b"Tj") + sdata.count(b"TJ")
                if total_raw_ops > max_pdf_text_ops:
                    raise DocumentExtractionError(
                        f"PDF exceeds maximum text-operator limit ({max_pdf_text_ops} ops)."
                    )

        parts: list[str] = []
        total_bytes = 0
        op_budget = [0]

        for page_num, page in enumerate(reader.pages, start=1):
            if time.monotonic() > deadline:
                raise DocumentExtractionError(
                    f"PDF text extraction exceeded time budget ({max_extract_seconds:.1f}s)."
                )

            page_text = _extract_pdf_page_visible_text(
                page,
                op_budget=op_budget,
                max_pdf_text_ops=max_pdf_text_ops,
                deadline=deadline,
                max_extract_seconds=max_extract_seconds,
            )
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
            "PDF contains no extractable visible UTF-8 text (scanned or invisible-only PDFs are rejected)."
        )
    return extracted


def _extract_pdf_page_visible_text(
    page,
    *,
    op_budget: list[int],
    max_pdf_text_ops: int,
    deadline: float,
    max_extract_seconds: float,
) -> str:
    """Extract only visible text from a single PDF page, stripping Tr=3, white, and micro-font text."""
    state_stack: list[list[object]] = []
    cur_state: list[object] = [0, False, 12.0]  # [render_mode, is_white_fill, font_size]
    visible_chunks: list[str] = []

    def _is_text_hidden(cm, tm) -> bool:
        if cur_state[0] == 3 or cur_state[1]:
            return True
        with contextlib.suppress(TypeError, ValueError, IndexError):
            tm_scale = max(math.hypot(float(tm[0]), float(tm[1])), math.hypot(float(tm[2]), float(tm[3])))
            cm_scale = max(math.hypot(float(cm[0]), float(cm[1])), math.hypot(float(cm[2]), float(cm[3])))
            eff_pt = abs(float(cur_state[2])) * (tm_scale or 1.0) * (cm_scale or 1.0)
            if 0.0 < eff_pt < 3.0:
                return True
        return False

    def _visitor_before(operator, operands, cm, tm) -> None:
        nonlocal cur_state
        op_budget[0] += 1
        if op_budget[0] > max_pdf_text_ops:
            raise DocumentExtractionError(
                f"PDF exceeds maximum text-operator limit ({max_pdf_text_ops} ops)."
            )
        if (op_budget[0] & 255) == 0 and time.monotonic() > deadline:
            raise DocumentExtractionError(
                f"PDF text extraction exceeded time budget ({max_extract_seconds:.1f}s)."
            )

        if operator == b"q":
            state_stack.append([cur_state[0], cur_state[1], cur_state[2]])
        elif operator == b"Q":
            if state_stack:
                cur_state = state_stack.pop()
        elif operator == b"Tf" and len(operands) >= 2:
            with contextlib.suppress(TypeError, ValueError):
                cur_state[2] = float(operands[1])
        elif operator == b"Tr" and operands:
            with contextlib.suppress(TypeError, ValueError):
                cur_state[0] = int(operands[0])
        elif operator == b"rg" and len(operands) >= 3:
            with contextlib.suppress(TypeError, ValueError):
                cur_state[1] = (
                    float(operands[0]) >= 0.97
                    and float(operands[1]) >= 0.97
                    and float(operands[2]) >= 0.97
                )
        elif operator == b"g" and len(operands) >= 1:
            with contextlib.suppress(TypeError, ValueError):
                cur_state[1] = float(operands[0]) >= 0.97
        elif operator == b"k" and len(operands) >= 4:
            with contextlib.suppress(TypeError, ValueError):
                cur_state[1] = (
                    float(operands[0]) <= 0.02
                    and float(operands[1]) <= 0.02
                    and float(operands[2]) <= 0.02
                    and float(operands[3]) <= 0.02
                )
        elif (
            operator in (b"Tj", b"TJ", b"'", b'"')
            and isinstance(operands, list)
            and _is_text_hidden(cm, tm)
        ):
            # Neutralize hidden drawing operands BEFORE pypdf TextExtraction buffers them into self.text
            operands.clear()

    def _visitor_text(text: str, cm, tm, font_dict, font_size: float) -> None:
        if not text:
            return
        cleaned = _INVISIBLE_UNICODE_RE.sub("", text).replace("\x00", "")
        if cleaned:
            visible_chunks.append(cleaned)

    page.extract_text(visitor_operand_before=_visitor_before, visitor_text=_visitor_text)
    return "".join(visible_chunks).strip()


def _is_hidden_docx_run(run_elem) -> bool:
    rpr = run_elem.find(f"{_W_NS}rPr")
    if rpr is None:
        return False
    for flag in (f"{_W_NS}vanish", f"{_W_NS}webHidden"):
        el = rpr.find(flag)
        if el is not None:
            val = (el.get(f"{_W_NS}val") or "true").strip().lower()
            if val not in ("0", "false", "off"):
                return True
    sz = rpr.find(f"{_W_NS}sz")
    if sz is not None:
        sz_val = (sz.get(f"{_W_NS}val") or "").strip()
        if sz_val.isdigit() and int(sz_val) <= 6:
            return True
    color = rpr.find(f"{_W_NS}color")
    if color is not None:
        cval = (color.get(f"{_W_NS}val") or "").strip().upper()
        if cval in ("FFFFFF", "FFF"):
            shd = rpr.find(f"{_W_NS}shd")
            fill = ((shd.get(f"{_W_NS}fill") if shd is not None else "") or "").strip().upper()
            if fill in ("", "AUTO", "FFFFFF", "FFF"):
                return True
    return False


def _extract_run_visible_text(run_elem) -> str:
    if _is_hidden_docx_run(run_elem):
        return ""
    pieces: list[str] = []
    for sub in run_elem:
        if sub.tag == f"{_W_NS}t" and sub.text:
            pieces.append(sub.text)
        elif sub.tag == f"{_W_NS}tab":
            pieces.append("\t")
        elif sub.tag in (f"{_W_NS}br", f"{_W_NS}cr"):
            pieces.append("\n")
    return "".join(pieces)


def _visible_docx_paragraph_text(p_elem) -> str:
    parts: list[str] = []
    for child in p_elem:
        if child.tag == f"{_W_NS}r":
            parts.append(_extract_run_visible_text(child))
        elif child.tag == f"{_W_NS}hyperlink":
            for sub in child:
                if sub.tag == f"{_W_NS}r":
                    parts.append(_extract_run_visible_text(sub))
    raw = "".join(parts).replace("\x00", "")
    return _INVISIBLE_UNICODE_RE.sub("", raw).strip()


def _extract_docx_text(
    raw_bytes: bytes,
    *,
    max_extracted_bytes: int,
    max_docx_elements: int = 15_000,
    max_extract_seconds: float = 3.0,
) -> str:
    if not raw_bytes.startswith(b"PK\x03\x04"):
        raise DocumentExtractionError("Uploaded .docx file lacks a valid OOXML archive header.")

    deadline = time.monotonic() + max(0.2, max_extract_seconds)
    _validate_docx_archive(
        raw_bytes,
        max_extracted_bytes=max_extracted_bytes,
        max_docx_elements=max_docx_elements,
        deadline=deadline,
    )

    try:
        doc = DocxDocument(io.BytesIO(raw_bytes))
    except Exception as exc:
        raise DocumentExtractionError("Malformed or unreadable .docx Word document.") from exc

    lines: list[str] = []
    total_bytes = 0
    seen_elements = 0

    for child in doc.element.body.iterchildren():
        seen_elements += 1
        if seen_elements > max_docx_elements:
            raise DocumentExtractionError(
                f"Word (.docx) document exceeds element limit ({max_docx_elements} blocks)."
            )
        if (seen_elements & 255) == 0 and time.monotonic() > deadline:
            raise DocumentExtractionError(
                f"Word (.docx) text extraction exceeded time budget ({max_extract_seconds:.1f}s)."
            )

        block_text = ""
        if isinstance(child, CT_P):
            text = _visible_docx_paragraph_text(child)
            if text:
                para = Paragraph(child, doc)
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
                cell_texts = []
                for cell in row.cells:
                    cell_paras = [_visible_docx_paragraph_text(p._element) for p in cell.paragraphs]
                    joined = " ".join(tp for tp in cell_paras if tp)
                    cell_texts.append(joined.replace("\n", " "))
                if any(cell_texts):
                    row_lines.append(" | ".join(cell_texts))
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
        raise DocumentExtractionError("Uploaded .docx file contains no extractable visible text.")
    return extracted


def extract_document_text(
    raw_bytes: bytes,
    filename: str | None,
    content_type: str | None = None,
    *,
    max_pdf_pages: int = 100,
    max_extracted_bytes: int = 2_097_152,
    max_pdf_text_ops: int = 25_000,
    max_docx_elements: int = 15_000,
    max_extract_seconds: float = 3.0,
) -> str:
    """Extract clean visible UTF-8/Markdown text from UTF-8, PDF, or Word (.docx) uploads."""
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
            max_pdf_text_ops=max_pdf_text_ops,
            max_extract_seconds=max_extract_seconds,
        )

    if (
        ext == ".docx"
        or ctype == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    ):
        return _extract_docx_text(
            raw_bytes,
            max_extracted_bytes=max_extracted_bytes,
            max_docx_elements=max_docx_elements,
            max_extract_seconds=max_extract_seconds,
        )

    if b"\x00" in raw_bytes or any(raw_bytes.startswith(sig) for sig in _BINARY_MAGIC_PREFIXES):
        raise DocumentExtractionError(
            "Unsupported binary format; upload UTF-8 text/Markdown, PDF (.pdf), or Word (.docx)."
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DocumentExtractionError("Uploaded file is not valid UTF-8 text.") from exc

    cleaned_plain = _INVISIBLE_UNICODE_RE.sub("", text)
    if not cleaned_plain.strip():
        raise DocumentExtractionError("Uploaded text document is empty.")
    return cleaned_plain

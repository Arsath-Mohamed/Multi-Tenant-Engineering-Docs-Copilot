"""Structure-aware Markdown and engineering document chunker with DoS bounds."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_FENCE_RE = re.compile(r"^```")


@dataclass(frozen=True, slots=True)
class TextChunk:
    """Single structured chunk extracted from an engineering document."""

    chunk_index: int
    section_path: str
    content: str
    token_count: int


def content_sha256(text: str) -> str:
    """Compute SHA-256 hex digest of normalized document text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def estimate_tokens(text: str) -> int:
    """Approximate token count for budget tracking."""
    words = len(text.split())
    return max(1, int(words * 1.3))


def _split_into_sections(markdown_text: str) -> list[tuple[str, str]]:
    """Split markdown into (section_path, section_body) tuples preserving code fences."""
    lines = markdown_text.replace("\r\n", "\n").split("\n")
    heading_stack: list[tuple[int, str]] = []
    sections: list[tuple[str, str]] = []
    current_lines: list[str] = []
    in_code_fence = False

    def flush() -> None:
        body = "\n".join(current_lines).strip()
        if body:
            path = " > ".join(h for _, h in heading_stack) or "Overview"
            sections.append((path, body))
        current_lines.clear()

    for line in lines:
        if _FENCE_RE.match(line.strip()):
            in_code_fence = not in_code_fence
            current_lines.append(line)
            continue

        if not in_code_fence:
            match = _HEADING_RE.match(line)
            if match:
                flush()
                level = len(match.group(1))
                heading_title = match.group(2).strip()
                while heading_stack and heading_stack[-1][0] >= level:
                    heading_stack.pop()
                heading_stack.append((level, heading_title))
                current_lines.append(line)
                continue

        current_lines.append(line)

    flush()
    return sections


def _coalesce_micro_sections(
    sections: list[tuple[str, str]],
    max_chars: int,
    min_section_chars: int = 160,
) -> list[tuple[str, str]]:
    """Coalesce degenerate micro-sections (e.g. adversarial `# h` bombs) up to max_chars."""
    if len(sections) <= 1:
        return sections

    merged: list[tuple[str, str]] = []
    buf_path = ""
    buf_bodies: list[str] = []
    buf_len = 0

    def flush_buf() -> None:
        nonlocal buf_path, buf_len
        if buf_bodies:
            merged.append((buf_path, "\n\n".join(buf_bodies)))
            buf_bodies.clear()
            buf_path = ""
            buf_len = 0

    for path, body in sections:
        if len(body) >= min_section_chars:
            if buf_bodies:
                if buf_len + 2 + len(body) <= max_chars and buf_len < min_section_chars:
                    buf_bodies.append(body)
                    buf_path = path
                    flush_buf()
                    continue
                flush_buf()
            merged.append((path, body))
            continue

        # Tiny section: buffer and merge up to max_chars
        if buf_bodies and buf_len + 2 + len(body) > max_chars:
            flush_buf()
        if not buf_bodies:
            buf_path = path
            buf_bodies.append(body)
            buf_len = len(body)
        else:
            buf_bodies.append(body)
            buf_len += 2 + len(body)

    flush_buf()
    return merged


def _split_section_blocks(section_body: str) -> list[str]:
    """Split a section into atomic blocks keeping fenced code blocks intact."""
    lines = section_body.split("\n")
    blocks: list[str] = []
    buf: list[str] = []
    in_code = False

    def flush_buf() -> None:
        text = "\n".join(buf).strip()
        if text:
            blocks.append(text)
        buf.clear()

    for line in lines:
        stripped = line.strip()
        if _FENCE_RE.match(stripped):
            if not in_code:
                flush_buf()
                in_code = True
                buf.append(line)
            else:
                buf.append(line)
                in_code = False
                flush_buf()
            continue

        if in_code:
            buf.append(line)
        elif stripped == "":
            flush_buf()
        else:
            buf.append(line)

    flush_buf()
    return blocks


def _hard_split_large_block(block: str, max_chars: int, overlap_chars: int) -> list[str]:
    """Split an oversized single block along line or word boundaries."""
    if len(block) <= max_chars:
        return [block]

    parts: list[str] = []
    start = 0
    step_back = min(overlap_chars, max_chars // 3)
    while start < len(block):
        end = min(len(block), start + max_chars)
        if end < len(block):
            newline_pos = block.rfind("\n", start + max_chars // 2, end)
            space_pos = block.rfind(" ", start + max_chars // 2, end)
            cut = newline_pos if newline_pos > start else space_pos
            if cut > start:
                end = cut
        chunk = block[start:end].strip()
        if chunk:
            parts.append(chunk)
        if end >= len(block):
            break
        start = max(end - step_back, start + 1)
    return parts


def chunk_engineering_document(
    raw_content: str,
    title: str = "",
    max_chars: int = 1100,
    overlap_chars: int = 180,
    max_chunks: int = 200,
) -> list[TextChunk]:
    """Chunk an engineering document by headings while bounding total chunk count."""
    if "\x00" in raw_content or "\x00" in title:
        raise ValueError("Document contains invalid NUL bytes")

    cleaned = raw_content.strip()
    if not cleaned:
        return []

    sections = _split_into_sections(cleaned)
    if not sections:
        sections = [(title or "Overview", cleaned)]
    else:
        sections = _coalesce_micro_sections(
            sections,
            max_chars=max_chars,
            min_section_chars=max(90, min(550, max_chars // 2)),
        )

    chunks: list[TextChunk] = []
    idx = 0

    def _append_chunk(section_path: str, chunk_text: str) -> None:
        nonlocal idx
        if idx >= max_chunks:
            raise ValueError(
                f"Document exceeds maximum allowed chunk count ({max_chunks}); split into smaller documents"
            )
        chunks.append(
            TextChunk(
                chunk_index=idx,
                section_path=section_path,
                content=chunk_text,
                token_count=estimate_tokens(chunk_text),
            )
        )
        idx += 1

    for section_path, section_body in sections:
        blocks = _split_section_blocks(section_body)
        expanded_blocks: list[str] = []
        for b in blocks:
            expanded_blocks.extend(_hard_split_large_block(b, max_chars, overlap_chars))

        current_parts: list[str] = []
        current_len = 0

        for block in expanded_blocks:
            block_len = len(block)
            separator_len = 2 if current_parts else 0
            if current_parts and current_len + separator_len + block_len > max_chars:
                chunk_text = "\n\n".join(current_parts).strip()
                _append_chunk(section_path, chunk_text)

                tail = current_parts[-1]
                overlap_seed = tail[-overlap_chars:].strip() if len(tail) > overlap_chars else tail
                if overlap_seed and len(overlap_seed) + 2 + block_len <= max_chars:
                    current_parts = [overlap_seed, block]
                    current_len = len(overlap_seed) + 2 + block_len
                else:
                    current_parts = [block]
                    current_len = block_len
            else:
                current_parts.append(block)
                current_len += separator_len + block_len

        if current_parts:
            chunk_text = "\n\n".join(current_parts).strip()
            _append_chunk(section_path, chunk_text)

    return chunks

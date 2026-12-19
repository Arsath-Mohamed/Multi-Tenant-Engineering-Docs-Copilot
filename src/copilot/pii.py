"""Regex- and checksum-based PII and token masking for common sensitive formats."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Common API keys / tokens
_SECRET_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,})\b")

# Candidate payment card numbers (13-19 digits with spaces or hyphens; validated via Luhn)
# Evaluated BEFORE Aadhaar and bare phones so 16-digit cards are never mislabelled as Aadhaar.
_CARD_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_.+-])(?:\d[\s-]?){12,18}\d(?![A-Za-z0-9_.-])")

# +91 / (+91) Indian phone numbers (e.g. +91-9876543210, (+91) 98765-43210, +919876543210)
_IN_PHONE_RE = re.compile(
    r"(?<!\w)(?:\(\s*\+91\s*\)|\+91)[\s.-]?(?:\d[\s.-]?){9}\d(?!\d)"
)

# General E.164 international phone numbers with optional country-code parentheses
_INTL_PHONE_RE = re.compile(
    r"(?<!\w)(?:\(\s*\+[1-9]\d{0,2}\s*\)|\+[1-9]\d{0,2})[\s.-]?(?:\(?\d{2,5}\)?[\s.-]?){1,4}\d{2,5}(?!\d)"
)

# Indian Aadhaar: exact 12 digits starting with 2-9 (spaced, hyphenated, or unspaced), never slicing a 16-digit number
_AADHAAR_RE = re.compile(
    r"(?<!\d[\s-])(?<![A-Za-z0-9_.+-])[2-9]\d{3}(?:[\s-]?\d{4}){2}(?![\s-]?\d|[A-Za-z0-9_.-])"
)

# Bare 10-digit Indian mobile numbers (starts 6-9, optional leading 0, optional space/dash/dot)
_BARE_IN_MOBILE_RE = re.compile(
    r"(?<![A-Za-z0-9_.+-])(?:0)?[6-9]\d{4}[\s.-]?\d{5}(?![A-Za-z0-9_.-])"
)

# Formatted 3-3-4 phones like (415) 555-0199 or 415-555-0199
_FORMATTED_10D_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9_.+-])(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?![A-Za-z0-9_.-])"
)

# Context-prefixed 10-digit phone numbers (covers 1-5 starting digits when explicitly labeled)
_MOBILE_CTX_RE = re.compile(
    r"(?i)(?:phone|mobile|cell|contact|call|tel|whatsapp|ph)\s*[:#-]?\s*(?:\(?\+?91\)?[\s.-]?|0)?([1-9]\d{4}[\s.-]?\d{5}|\d{3}[\s.-]\d{3}[\s.-]\d{4})(?!\d)"
)

# Indian PAN: 5 letters + 4 digits + 1 letter (both uppercase and lowercase)
_PAN_RE = re.compile(r"(?<![A-Za-z0-9_.-])[A-Za-z]{5}[0-9]{4}[A-Za-z](?![A-Za-z0-9_.-])")

# US SSN
_SSN_RE = re.compile(r"(?<![A-Za-z0-9_.-])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9_.-])")

# Email addresses
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _passes_luhn(digits: str) -> bool:
    if len(set(digits)) <= 1:
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Result of PII redaction with per-category match counts."""

    text: str
    counts: dict[str, int]

    @property
    def total_redactions(self) -> int:
        return sum(self.counts.values())


def mask_pii(text: str) -> RedactionResult:
    """Mask common PII formats: cards, phones (+91/paren/bare 10-digit), Aadhaar, PAN, SSN, emails, tokens."""
    if not text:
        return RedactionResult(text=text, counts={})

    counts: dict[str, int] = {}

    def _sub(pattern: re.Pattern[str], replacement: str, category: str, value: str) -> str:
        value, n = pattern.subn(replacement, value)
        if n:
            counts[category] = counts.get(category, 0) + n
        return value

    out = text
    out = _sub(_SECRET_RE, "[REDACTED_SECRET]", "secret", out)

    def _mask_card(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if 13 <= len(digits) <= 19 and _passes_luhn(digits):
            counts["card"] = counts.get("card", 0) + 1
            return "[REDACTED_CARD]"
        return raw

    # Cards first so 16-digit cards are not partially swallowed by 12-digit Aadhaar
    out = _CARD_CANDIDATE_RE.sub(_mask_card, out)

    out = _sub(_IN_PHONE_RE, "[REDACTED_PHONE]", "phone", out)

    def _mask_intl_phone(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        if 9 <= len(digits) <= 15:
            counts["phone"] = counts.get("phone", 0) + 1
            return "[REDACTED_PHONE]"
        return match.group(0)

    out = _INTL_PHONE_RE.sub(_mask_intl_phone, out)
    out = _sub(_AADHAAR_RE, "[REDACTED_AADHAAR]", "aadhaar", out)
    out = _sub(_BARE_IN_MOBILE_RE, "[REDACTED_PHONE]", "phone", out)
    out = _sub(_FORMATTED_10D_PHONE_RE, "[REDACTED_PHONE]", "phone", out)

    def _mask_ctx_mobile(match: re.Match[str]) -> str:
        full = match.group(0)
        num = match.group(1)
        counts["phone"] = counts.get("phone", 0) + 1
        return full.replace(num, "[REDACTED_PHONE]")

    out = _MOBILE_CTX_RE.sub(_mask_ctx_mobile, out)
    out = _sub(_PAN_RE, "[REDACTED_PAN]", "pan", out)
    out = _sub(_SSN_RE, "[REDACTED_SSN]", "ssn", out)
    out = _sub(_EMAIL_RE, "[REDACTED_EMAIL]", "email", out)

    return RedactionResult(text=out, counts=counts)

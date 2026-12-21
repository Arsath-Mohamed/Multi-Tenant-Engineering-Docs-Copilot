"""Linear-time O(N) regex and checksum masking for common PII and secret formats.

Designed to avoid catastrophic regex backtracking (ReDoS) on adversarial inputs.
Limitations: regex/checksum based only; unstructured entities like person names and
street addresses are not detected.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Engineering identifier/metric words that precede numeric IDs (supports snake_case *_id and space-separated IDs)
_TECH_ID_PREFIX_RE = re.compile(
    r"(?i)(?:[a-z0-9_]*_(?:id|uid|gid|pid|sid|tid|ts|ms|ns|num|cnt|count|size|bytes|len|offset|port|hash|digest|seq|code)|incident|inc|job(?:\s+id)?|trace(?:\s+id)?|span(?:\s+id)?|request(?:\s+id)?|req(?:\s+id)?|order(?:\s+id)?|user(?:\s+id)?|tenant(?:\s+id)?|session(?:\s+id)?|kafka\s+offset|offset|build(?:\s+id)?|run(?:\s+id)?|commit|sha|digest|checksum|ticket|issue|pid|port|metric|partition|seq|sequence|memory|mem|ram|heap|disk|quota|limit|capacity|bytes|size|epoch|timestamp|inode)\s*[:#=-]?\s*$"
)
_TECH_UNIT_SUFFIX_RE = re.compile(
    r"(?i)^\s*(?:bytes?|bits?|kb|mb|gb|tb|kib|mib|gib|tib|ms|us|ns|secs?|seconds?|rows?|items?|chunks?|tokens?)\b"
)

# Team/role email local-parts that are operational aliases rather than personal PII
_SAFE_ROLE_EMAIL_LOCAL_PARTS = frozenset(
    {
        "oncall",
        "on-call",
        "sre",
        "devops",
        "alerts",
        "alerting",
        "security",
        "secops",
        "noreply",
        "no-reply",
        "support",
        "platform",
        "billing",
        "eng",
        "engineering",
        "ops",
        "status",
        "admin",
    }
)

# 1. Explicit prefixed secret tokens (anchored prefixes prevent backtracking)
_PREFIXED_SECRET_RE = re.compile(
    r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,128}\b"
    r"|\b(?:sk-[A-Za-z0-9_-]{16,128}|gh[pousr]_[A-Za-z0-9]{16,128}|github_pat_[A-Za-z0-9_]{20,128}|AIza[0-9A-Za-z_-]{20,128}|pk_live_[A-Za-z0-9]{16,128}|rk_live_[A-Za-z0-9]{16,128})\b"
)

# 2. Bearer / JWT tokens (anchored by 'Bearer ' or 'eyJ' prefix)
_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,512}=*")
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,256}\.[A-Za-z0-9_-]{6,512}\.[A-Za-z0-9_-]{6,512}(?![A-Za-z0-9_-])"
)

# 3. Key-value secrets (password=..., api_key=..., secret=..., token=...)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|db_password|api_key|apikey|secret_key|access_token|auth_token|client_secret|secret)\s*([:=])\s*(?!\[REDACTED_)([\"']?)([^\s\"'`,;]{4,128})\3"
)

# 4. Flat candidate card spans (no nested quantifiers -> strictly linear)
_CARD_SPAN_RE = re.compile(r"(?<![A-Za-z0-9_])\d[\d -]{11,22}\d(?![A-Za-z0-9_])(?!\.\d)")

# 5. +91 / (+91) Indian phone numbers (flat bounded groups, allows sentence-ending '.')
_IN_PHONE_RE = re.compile(
    r"(?<!\w)(?:\(\s*\+91\s*\)|\+91)[\s.-]?\d{5}[\s.-]?\d{5}(?![A-Za-z0-9_])(?!\.\d)"
)

# 6. Toll-free numbers (1800-..., 1-800-..., 1860-...)
_TOLL_FREE_RE = re.compile(
    r"(?<!\w)(?:1[\s.-])?1?8(?:00|60|88|77|66)[\s.-]\d{3,4}[\s.-]\d{3,4}(?![A-Za-z0-9_])(?!\.\d)"
)

# 7. Indian STD landlines (e.g. 011-23456789, 022-2654-3210, 080 41234567)
_IN_LANDLINE_RE = re.compile(
    r"(?<![A-Za-z0-9_.+-])0\d{2,4}[\s-]\d{3,4}[\s-]?\d{4}(?![A-Za-z0-9_])(?!\.\d)"
)

# 8. General E.164 international phone numbers (+<cc> + flat digit/separator span)
_INTL_PHONE_RE = re.compile(
    r"(?<!\w)(?:\(\s*\+[1-9]\d{0,2}\s*\)|\+[1-9]\d{0,2})[\s.-](?:\(\d{2,5}\)[\s.-]?|\d{2,5}[\s.-]?)\d[\d .-]{3,14}\d(?![A-Za-z0-9_])(?!\.\d)"
)

# 9. Validated NANP/10-digit formatted phones (area & exchange 2-9 -> avoids 100-200-3000)
_NANP_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9_.+-])(?:\([2-9]\d{2}\)|[2-9]\d{2})[\s.-][2-9]\d{2}[\s.-]\d{4}(?![A-Za-z0-9_])(?!\.\d)"
)

# 10. Bare 10-digit Indian mobile numbers (starts 6-9, optional space/hyphen; guarded against tech IDs)
_BARE_IN_MOBILE_RE = re.compile(
    r"(?<![A-Za-z0-9_.+-])[6-9]\d{4}[\s-]?\d{5}(?![A-Za-z0-9_])(?!\.\d)"
)

_LABELED_AADHAAR_RE = re.compile(
    r"(?i)(\b(?:aadhaar|uidai)\b[^\n\d]{0,20})([1-9]\d{3}(?:[\s-]?\d{4}){2})(?![\s-]?\d)(?![A-Za-z0-9_])(?!\.\d)"
)
_EXPLICIT_PII_LABEL_RE = re.compile(
    r"(?i)\b(?:aadhaar|uidai|pan|ssn|mobile|phone|cell|tel|whatsapp|card)\b"
)

# 11. Aadhaar (12 digits starting 2-9, spaced/hyphenated/unspaced; guarded against 16-digit spans & tech IDs)
_AADHAAR_RE = re.compile(
    r"(?<!\d[\s-])(?<![A-Za-z0-9_.+-])[2-9]\d{3}(?:[\s-]?\d{4}){2}(?![\s-]?\d)(?![A-Za-z0-9_])(?!\.\d)"
)

# 12. Indian PAN (uppercase & lowercase; allows PAN-ABCDE1234F and sentence-ending '.')
_PAN_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]{5}[0-9]{4}[A-Za-z](?![A-Za-z0-9_])(?!\.\d)")

# 13. US SSN
_SSN_RE = re.compile(r"(?<![A-Za-z0-9_.-])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9_])(?!\.\d)")

# Bounded email regex applied ONLY on short slices around '@' indices -> strictly O(N)
_EMAIL_LOCAL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}$")
_EMAIL_DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b")

# Bounded credential URI regex applied ONLY around '://' indices -> strictly O(N)
_CRED_URI_RE = re.compile(
    r"\b([a-zA-Z][a-zA-Z0-9+.-]{1,15})://([^\s:/@]{1,64}):([^\s/@]{1,128})@([^\s,;'\"]+)"
)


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


def _has_tech_id_prefix(text: str, start_pos: int, end_pos: int | None = None) -> bool:
    prefix_window = text[max(0, start_pos - 40) : start_pos]
    if _EXPLICIT_PII_LABEL_RE.search(prefix_window):
        return False
    if _TECH_ID_PREFIX_RE.search(prefix_window):
        return True
    if end_pos is not None:
        suffix_window = text[end_pos : min(len(text), end_pos + 24)]
        if _TECH_UNIT_SUFFIX_RE.match(suffix_window):
            return True
    return False


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Result of PII and secret masking with per-category match counts."""

    text: str
    counts: dict[str, int]

    @property
    def total_redactions(self) -> int:
        return sum(self.counts.values())


def _mask_pem_blocks(text: str, counts: dict[str, int]) -> str:
    if "-----BEGIN" not in text:
        return text
    pem_re = re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]{0,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----)?"
    )
    out, n = pem_re.subn("[REDACTED_PRIVATE_KEY]", text)
    if n:
        counts["private_key"] = counts.get("private_key", 0) + n
    return out


def _mask_credential_uris(text: str, counts: dict[str, int]) -> str:
    if "://" not in text:
        return text

    def _repl(m: re.Match[str]) -> str:
        counts["secret"] = counts.get("secret", 0) + 1
        return f"{m.group(1)}://{m.group(2)}:[REDACTED_SECRET]@{m.group(4)}"

    return _CRED_URI_RE.sub(_repl, text)


def _mask_emails_linear(text: str, counts: dict[str, int]) -> str:
    if "@" not in text:
        return text

    out_parts: list[str] = []
    cursor = 0
    pos = text.find("@", cursor)
    while pos != -1:
        local_window = text[max(cursor, pos - 64) : pos]
        domain_window = text[pos + 1 : min(len(text), pos + 220)]
        lm = _EMAIL_LOCAL_RE.search(local_window)
        dm = _EMAIL_DOMAIN_RE.match(domain_window)
        if lm and dm:
            local_part = lm.group(0)
            email_start = pos - len(local_part)
            email_end = pos + 1 + dm.end()
            # Ensure left boundary wasn't truncated mid-token beyond 64 chars
            if (email_start == 0 or not text[email_start - 1].isalnum()) and (
                local_part.lower() not in _SAFE_ROLE_EMAIL_LOCAL_PARTS
            ):
                out_parts.append(text[cursor:email_start])
                out_parts.append("[REDACTED_EMAIL]")
                counts["email"] = counts.get("email", 0) + 1
                cursor = email_end
                pos = text.find("@", cursor)
                continue
        pos = text.find("@", pos + 1)

    if cursor == 0:
        return text
    out_parts.append(text[cursor:])
    return "".join(out_parts)


def mask_pii(text: str) -> RedactionResult:
    """Mask common PII and secret formats in strictly linear time without ReDoS risk."""
    if not text:
        return RedactionResult(text=text, counts={})

    counts: dict[str, int] = {}

    def _sub(pattern: re.Pattern[str], replacement: str, category: str, value: str) -> str:
        value, n = pattern.subn(replacement, value)
        if n:
            counts[category] = counts.get(category, 0) + n
        return value

    out = text
    out = _mask_pem_blocks(out, counts)
    out = _mask_credential_uris(out, counts)
    out = _sub(_PREFIXED_SECRET_RE, "[REDACTED_SECRET]", "secret", out)
    out = _sub(_BEARER_TOKEN_RE, "Bearer [REDACTED_TOKEN]", "secret", out)
    out = _sub(_JWT_RE, "[REDACTED_JWT]", "secret", out)

    def _kv_repl(m: re.Match[str]) -> str:
        counts["secret"] = counts.get("secret", 0) + 1
        return f"{m.group(1)}{m.group(2)}{m.group(3)}[REDACTED_SECRET]{m.group(3)}"

    out = _KV_SECRET_RE.sub(_kv_repl, out)

    # Cards BEFORE Aadhaar & phones so 16-digit cards are never mislabelled as Aadhaar
    def _card_repl(m: re.Match[str]) -> str:
        raw = m.group(0)
        digits = "".join(ch for ch in raw if ch.isdigit())
        if 13 <= len(digits) <= 19 and _passes_luhn(digits):
            counts["card"] = counts.get("card", 0) + 1
            return "[REDACTED_CARD]"
        return raw

    out = _CARD_SPAN_RE.sub(_card_repl, out)

    out = _sub(_IN_PHONE_RE, "[REDACTED_PHONE]", "phone", out)
    out = _sub(_TOLL_FREE_RE, "[REDACTED_PHONE]", "phone", out)
    out = _sub(_IN_LANDLINE_RE, "[REDACTED_PHONE]", "phone", out)

    def _intl_repl(m: re.Match[str]) -> str:
        digits = "".join(ch for ch in m.group(0) if ch.isdigit())
        if 9 <= len(digits) <= 15:
            counts["phone"] = counts.get("phone", 0) + 1
            return "[REDACTED_PHONE]"
        return m.group(0)

    out = _INTL_PHONE_RE.sub(_intl_repl, out)
    out = _sub(_NANP_PHONE_RE, "[REDACTED_PHONE]", "phone", out)

    def _bare_mobile_repl(m: re.Match[str]) -> str:
        if _has_tech_id_prefix(out, m.start(), m.end()):
            return m.group(0)
        counts["phone"] = counts.get("phone", 0) + 1
        return "[REDACTED_PHONE]"

    out = _BARE_IN_MOBILE_RE.sub(_bare_mobile_repl, out)

    def _labeled_aadhaar_repl(m: re.Match[str]) -> str:
        counts["aadhaar"] = counts.get("aadhaar", 0) + 1
        return f"{m.group(1)}[REDACTED_AADHAAR]"

    out = _LABELED_AADHAAR_RE.sub(_labeled_aadhaar_repl, out)

    def _aadhaar_repl(m: re.Match[str]) -> str:
        if _has_tech_id_prefix(out, m.start(), m.end()):
            return m.group(0)
        counts["aadhaar"] = counts.get("aadhaar", 0) + 1
        return "[REDACTED_AADHAAR]"

    out = _AADHAAR_RE.sub(_aadhaar_repl, out)
    out = _sub(_PAN_RE, "[REDACTED_PAN]", "pan", out)

    def _ssn_repl(m: re.Match[str]) -> str:
        if _has_tech_id_prefix(out, m.start(), m.end()):
            return m.group(0)
        counts["ssn"] = counts.get("ssn", 0) + 1
        return "[REDACTED_SSN]"

    out = _SSN_RE.sub(_ssn_repl, out)
    out = _mask_emails_linear(out, counts)

    return RedactionResult(text=out, counts=counts)

"""PII sanitisation engine.

Designed to be defensive rather than clever:

* Unicode is NFKC-normalised and common non-ASCII digit sets are mapped to
  ASCII before matching, so full-width / Arabic-Indic digits cannot be used to
  smuggle a card number past the detector.
* Zero-width and bidirectional control characters are stripped, defeating the
  classic ``4111\\u200b1111...`` evasion.
* Emails are redacted first, then card-shaped digit runs (13-19 digits,
  separators allowed), then SSNs (dashed or bare 9 digits).  Redacting cards
  before SSNs prevents a spaced card from being partially eaten by the SSN
  pattern.
* Redaction is idempotent: running the sanitizer twice produces identical
  output.

Every replacement uses the exact ``<REDACTED: TYPE>`` marker required by the
spec.  The sanitizer never logs or returns the matched value.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

REDACTED_EMAIL = "<REDACTED: EMAIL>"
REDACTED_CARD = "<REDACTED: CREDIT_CARD>"
REDACTED_SSN = "<REDACTED: SSN>"

# Email local part / domain. Deliberately bounded and non-backtracking-heavy.
_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+",
    re.IGNORECASE,
)

# 13-19 digits, optionally single-separated by space or dash.
# Lookarounds keep us from starting/ending in the middle of a longer run.
_CARD_RE = re.compile(r"(?<![\d\-])(?:\d[ \-]?){12,18}\d(?![\d\-])")

# SSN: 3-2-4 with optional dash/space, or a bare 9-digit run.
_SSN_RE = re.compile(r"(?<![\d\-])\d{3}[\- ]?\d{2}[\- ]?\d{4}(?![\d\-])")

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff\u202a-\u202e\u2066-\u2069]")

# Map the most common non-ASCII decimal digit blocks to ASCII 0-9.
_DIGIT_TRANSLATION = str.maketrans(
    "٠١٢٣٤٥٦٧٨٩"  # Arabic-Indic
    "۰۱۲۳۴۵۶۷۸۹"  # Extended Arabic-Indic (Persian)
    "०१२३४५६७८९"  # Devanagari
    "০১২৩৪৫৬৭৮৯",  # Bengali
    "0123456789" * 4,
)


@dataclass(frozen=True)
class SanitizationResult:
    text: str
    counts: Dict[str, int] = field(default_factory=dict)

    @property
    def total_redactions(self) -> int:
        return sum(self.counts.values())


def _normalize(text: str) -> str:
    """Normalise away evasive Unicode tricks without changing visible content."""
    text = unicodedata.normalize("NFKC", text)
    text = _ZERO_WIDTH_RE.sub("", text)
    text = text.translate(_DIGIT_TRANSLATION)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _digits_only(value: str) -> str:
    return re.sub(r"\D", "", value)


def _redact_cards(text: str) -> Tuple[str, int]:
    def _replace(match: "re.Match[str]") -> str:
        digits = _digits_only(match.group(0))
        if 13 <= len(digits) <= 19:
            return REDACTED_CARD
        return match.group(0)

    return _CARD_RE.subn(_replace, text)


def _redact_ssns(text: str) -> Tuple[str, int]:
    def _replace(match: "re.Match[str]") -> str:
        digits = _digits_only(match.group(0))
        # A bare 9-digit run is treated as an SSN per the spec.  A 13+ digit
        # run would have been consumed by the card pass already.
        if len(digits) == 9:
            return REDACTED_SSN
        return match.group(0)

    return _SSN_RE.subn(_replace, text)


class Sanitizer:
    """Stateless PII redactor with per-call counts."""

    def __init__(self, max_length: int = 4000) -> None:
        self._max_length = max_length

    def sanitize(self, message: str) -> SanitizationResult:
        if not isinstance(message, str):
            raise TypeError("message must be a string")

        # Defensive cap even though the API layer validates length first.
        truncated = message[: self._max_length]
        normalized = _normalize(truncated)

        counts: Dict[str, int] = {}

        # 1) Emails
        normalized, email_count = _EMAIL_RE.subn(REDACTED_EMAIL, normalized)
        if email_count:
            counts["email"] = email_count

        # 2) Payment cards (before SSNs, see module docstring)
        normalized, card_count = _redact_cards(normalized)
        if card_count:
            counts["credit_card"] = card_count

        # 3) SSNs
        normalized, ssn_count = _redact_ssns(normalized)
        if ssn_count:
            counts["ssn"] = ssn_count

        return SanitizationResult(text=normalized, counts=counts)

    def redaction_types(self) -> List[str]:
        return ["email", "credit_card", "ssn"]

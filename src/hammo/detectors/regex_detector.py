# SPDX-License-Identifier: GPL-3.0-or-later
"""Regex and mathematical-checksum detector for structured PII and secrets."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import ipaddress
import math
from pathlib import Path
import re
import tomllib
from typing import Callable, Sequence

from hammo.detectors.base import Detector, Span

DEFAULT_PATTERNS_PATH = Path(__file__).resolve().parent / "patterns" / "national_ids.toml"

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s<>\"']+")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
# Broad IPv6 candidate; validated strictly via stdlib `ipaddress.IPv6Address` to
# avoid false positives on timestamps (e.g., 12:34:56) or ratios.
_IPV6_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9:])[0-9A-Fa-f:]{3,39}(?![A-Za-z0-9:])")

# Candidate 13-19 digit sequences with optional single spaces or hyphens.
_CARD_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])")

# ISO 13616 IBAN candidate (uppercase country prefix + 2 check digits + BBAN).
_IBAN_CANDIDATE_RE = re.compile(
    r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b"
)

# International (+CC ...) and formatted local phone numbers; rejects ISO dates.
_PHONE_RE = re.compile(
    r"(?<!\d)"
    r"(?:"
    r"\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:\d[\s.-]?){6,12}\d"
    r"|"
    r"(?:\(\d{2,4}\)[\s.-]?\d{3,4}[\s.-]?\d{3,4})"
    r"|"
    r"(?:\d{3}[.\s-]\d{3}[.\s-]\d{4})"
    r")"
    r"(?!\d)"
)
_ISO_DATE_RE = re.compile(r"^\d{4}[-./]\d{1,2}[-./]\d{1,2}$")

# Common API key / token prefixes (capture group 1 if present selects only the secret).
_PREFIX_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-|demo-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bBearer\s+([A-Za-z0-9._~+/-]{20,}=*)"),
)

_HIGH_ENTROPY_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_/+-])[A-Za-z0-9_/+-]{24,128}={0,2}(?![A-Za-z0-9_/+=-])"
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def luhn_check(digits: str) -> bool:
    """Return True if `digits` satisfies the Luhn checksum and is non-trivial."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def iban_check(candidate: str) -> bool:
    """Validate IBAN structure and ISO 13616 MOD-97-10 checksum."""
    compact = candidate.replace(" ", "").upper()
    if not (15 <= len(compact) <= 34):
        return False
    if not (compact[:2].isalpha() and compact[2:4].isdigit() and compact[4:].isalnum()):
        return False
    rearranged = compact[4:] + compact[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(expanded) % 97 == 1


def es_dni_check(candidate: str) -> bool:
    """Validate Spanish DNI mod-23 check letter."""
    compact = candidate.strip().upper()
    if len(compact) != 9 or not compact[:8].isdigit():
        return False
    letters = "TRWAGMYFPDXBNJZSQVHLCKE"
    return letters[int(compact[:8]) % 23] == compact[8]


def fr_nir_check(candidate: str) -> bool:
    """Validate French NIR/INSEE 2-digit mod-97 control key."""
    compact = re.sub(r"\s+", "", candidate).upper()
    if len(compact) != 15:
        return False
    body = compact[:13].replace("2A", "19").replace("2B", "18")
    key = compact[13:]
    if not (body.isdigit() and key.isdigit()):
        return False
    expected = 97 - (int(body) % 97)
    return expected == int(key)


_CHECKSUM_VALIDATORS: dict[str, Callable[[str], bool]] = {
    "none": lambda _v: True,
    "luhn": lambda v: luhn_check(re.sub(r"\D", "", v)),
    "iban": iban_check,
    "es_dni": es_dni_check,
    "fr_nir": fr_nir_check,
}


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_high_entropy_secret(token: str) -> bool:
    """Heuristic filter to catch opaque secrets without flagging normal prose."""
    if _UUID_RE.match(token):
        return False
    # Avoid flagging long snake_case/camelCase identifiers unless they carry digits
    # and high character diversity.
    has_lower = any("a" <= c <= "z" for c in token)
    has_upper = any("A" <= c <= "Z" for c in token)
    has_digit = any("0" <= c <= "9" for c in token)
    has_symbol = any(c in "_/+=-" for c in token)
    class_count = sum((has_lower, has_upper, has_digit, has_symbol))
    if class_count < 3 and not (has_digit and (has_lower or has_upper) and len(token) >= 32):
        return False
    return shannon_entropy(token) >= 3.75


@dataclass(frozen=True, slots=True)
class PatternRule:
    """A compiled pluggable pattern rule loaded from TOML."""

    rule_id: str
    label: str
    pattern: re.Pattern[str]
    score: float
    checksum: Callable[[str], bool]


def load_pattern_file(path: Path) -> list[PatternRule]:
    """Load and compile pattern rules from a TOML file."""
    with path.open("rb") as fh:
        raw = tomllib.load(fh)
    rules: list[PatternRule] = []
    for entry in raw.get("patterns", []):
        checksum_name = entry.get("checksum", "none")
        validator = _CHECKSUM_VALIDATORS.get(checksum_name)
        if validator is None:
            raise ValueError(f"Unknown checksum validator {checksum_name!r} in {path}")
        rules.append(
            PatternRule(
                rule_id=str(entry["id"]),
                label=str(entry["label"]).upper(),
                pattern=re.compile(str(entry["regex"])),
                score=float(entry.get("score", 0.9)),
                checksum=validator,
            )
        )
    return rules


def _trim_url_trailing_punctuation(text: str, start: int, end: int) -> int:
    """Trim trailing sentence punctuation from a matched URL."""
    segment = text[start:end]
    while segment and segment[-1] in ".,;:!?":
        segment = segment[:-1]
    while segment.endswith(")") and segment.count(")") > segment.count("("):
        segment = segment[:-1]
    return start + len(segment)


class RegexDetector(Detector):
    """Detects structured PII and credentials using regexes and checksums."""

    name = "regex"

    def __init__(
        self,
        pattern_files: Sequence[Path] | None = None,
        include_default_patterns: bool = True,
    ) -> None:
        self.rules: list[PatternRule] = []
        if include_default_patterns and DEFAULT_PATTERNS_PATH.exists():
            self.rules.extend(load_pattern_file(DEFAULT_PATTERNS_PATH))
        if pattern_files:
            for pattern_file in pattern_files:
                self.rules.extend(load_pattern_file(pattern_file))

    def detect(self, text: str) -> list[Span]:
        if not text:
            return []
        spans: list[Span] = []

        # Emails
        for match in _EMAIL_RE.finditer(text):
            spans.append(Span(match.start(), match.end(), "EMAIL", score=0.96))

        # URLs
        for match in _URL_RE.finditer(text):
            end = _trim_url_trailing_punctuation(text, match.start(), match.end())
            if end > match.start() + 8:
                spans.append(Span(match.start(), end, "URL", score=0.90))

        # IPv4 & IPv6
        for match in _IPV4_RE.finditer(text):
            spans.append(Span(match.start(), match.end(), "IP", score=0.90))

        for match in _IPV6_CANDIDATE_RE.finditer(text):
            candidate = match.group(0)
            if candidate.count(":") < 2:
                continue
            try:
                ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            spans.append(Span(match.start(), match.end(), "IP", score=0.90))

        # Credit cards (Luhn validated)
        for match in _CARD_CANDIDATE_RE.finditer(text):
            digits = re.sub(r"\D", "", match.group(0))
            if luhn_check(digits):
                spans.append(Span(match.start(), match.end(), "CREDIT_CARD", score=0.98))

        # IBAN (ISO 13616 MOD-97 validated)
        for match in _IBAN_CANDIDATE_RE.finditer(text):
            if iban_check(match.group(0)):
                spans.append(Span(match.start(), match.end(), "IBAN", score=0.98))

        # Phone numbers
        for match in _PHONE_RE.finditer(text):
            raw_phone = match.group(0)
            if _ISO_DATE_RE.match(raw_phone):
                continue
            digits = re.sub(r"\D", "", raw_phone)
            if 7 <= len(digits) <= 15:
                spans.append(Span(match.start(), match.end(), "PHONE", score=0.85))

        # Prefix-based API keys / tokens
        for pat in _PREFIX_SECRET_PATTERNS:
            for match in pat.finditer(text):
                if match.lastindex:
                    start, end = match.span(1)
                else:
                    start, end = match.span(0)
                spans.append(Span(start, end, "API_KEY", score=0.96))

        # High-entropy opaque tokens
        for match in _HIGH_ENTROPY_CANDIDATE_RE.finditer(text):
            token = match.group(0)
            if _is_high_entropy_secret(token):
                spans.append(Span(match.start(), match.end(), "API_KEY", score=0.80))

        # Pluggable national ID patterns
        for rule in self.rules:
            for match in rule.pattern.finditer(text):
                value = match.group(0)
                if rule.checksum(value):
                    spans.append(Span(match.start(), match.end(), rule.label, score=rule.score))

        return spans

# SPDX-License-Identifier: GPL-3.0-or-later
"""Core redaction and restoration pipeline."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import re
from typing import Sequence

from hammo.detectors.base import Detector, Span
from hammo.detectors.regex_detector import RegexDetector
from hammo.mapping import PlaceholderMap
from hammo.merge import resolve_overlaps

HONEST_WARNING = (
    "Warning: Automated redaction is best-effort and can miss sensitive data "
    "(including names, context clues, or unformatted secrets). "
    "Output is NOT guaranteed safe or anonymous; review it before sharing."
)


@dataclass(slots=True)
class RedactResult:
    """Result of redacting a text document."""

    text: str
    mapping: PlaceholderMap
    spans: list[Span]
    counts_by_label: dict[str, int]


@dataclass(slots=True)
class RestoreResult:
    """Result of restoring placeholders in a text document."""

    text: str
    replacements: int


def redact_text(
    text: str,
    detectors: Sequence[Detector] | None = None,
    mapping: PlaceholderMap | None = None,
) -> RedactResult:
    """Detect sensitive spans in `text` and replace them with stable placeholders."""
    active_detectors: Sequence[Detector] = (
        detectors if detectors is not None else (RegexDetector(),)
    )
    active_map = mapping if mapping is not None else PlaceholderMap()

    raw_spans: list[Span] = []
    for detector in active_detectors:
        raw_spans.extend(detector.detect(text))

    resolved = resolve_overlaps(raw_spans)
    if not resolved:
        return RedactResult(
            text=text,
            mapping=active_map,
            spans=[],
            counts_by_label={},
        )

    parts: list[str] = []
    cursor = 0
    counts: Counter[str] = Counter()

    for span in resolved:
        parts.append(text[cursor : span.start])
        original_value = text[span.start : span.end]
        placeholder = active_map.get_or_create(span.label, original_value)
        parts.append(placeholder)
        counts[span.label] += 1
        cursor = span.end

    parts.append(text[cursor:])

    return RedactResult(
        text="".join(parts),
        mapping=active_map,
        spans=resolved,
        counts_by_label=dict(sorted(counts.items())),
    )


def _normalize_stem(stem: str) -> str:
    return re.sub(r"[\s_-]+", "_", stem.strip()).upper()


def _build_restore_pattern(stems: Sequence[str]) -> re.Pattern[str]:
    # Sort longer stems first so e.g. API_KEY_10 precedes API_KEY_1.
    sorted_stems = sorted(stems, key=lambda s: (-len(s), s))
    stem_regexes = [
        r"[\s_-]+".join(re.escape(part) for part in stem.split("_"))
        for stem in sorted_stems
    ]
    stem_alt = "|".join(stem_regexes)

    return re.compile(
        rf"(?:\[\s*\[\s*(?P<dbl_stem>{stem_alt})\s*(?P<dbl_poss>['’]s|['’])?\s*\]\s*\]"
        rf"|\[\s*(?P<sgl_stem>{stem_alt})\s*(?P<sgl_poss>['’]s|['’])?\s*\]"
        rf"|(?<![A-Za-z0-9_])(?P<bare_stem>{stem_alt})(?![A-Za-z0-9_]))",
        flags=re.IGNORECASE,
    )


def restore_text(text: str, mapping: PlaceholderMap) -> RestoreResult:
    """Restore placeholders in `text` using `mapping`.

    Tolerates common LLM transformations such as casing changes (`[[email_1]]`),
    added spaces (`[[ EMAIL 1 ]]`), hyphens (`[[EMAIL-1]]`), dropped brackets
    (`EMAIL_1`), and possessives inside or outside brackets (`[[PERSON_1's]]`).
    """
    if not text or not mapping.entries:
        return RestoreResult(text=text, replacements=0)

    stem_to_value: dict[str, str] = {}
    for placeholder, entry in mapping.entries.items():
        stem = _normalize_stem(placeholder.strip("[]"))
        stem_to_value[stem] = entry.value

    pattern = _build_restore_pattern(list(stem_to_value.keys()))
    replacements = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal replacements
        stem = match.group("dbl_stem") or match.group("sgl_stem") or match.group("bare_stem")
        possessive = match.group("dbl_poss") or match.group("sgl_poss") or ""
        if stem is None:
            return match.group(0)
        normalized = _normalize_stem(stem)
        original = stem_to_value.get(normalized)
        if original is None:
            return match.group(0)
        replacements += 1
        return f"{original}{possessive}"

    restored = pattern.sub(_replace, text)
    return RestoreResult(text=restored, replacements=replacements)

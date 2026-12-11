# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic span overlap resolution."""

from __future__ import annotations

from typing import Sequence

from hammo.detectors.base import Span


def resolve_overlaps(spans: Sequence[Span]) -> list[Span]:
    """Select a non-overlapping subset of spans.

    When two spans overlap, prefer:
    1. The longer span (so a full URL or IBAN beats an embedded fragment).
    2. Higher confidence score.
    3. Earlier start offset (deterministic tie-breaker).
    """
    if not spans:
        return []

    ranked = sorted(
        spans,
        key=lambda s: (-s.length, -s.score, s.start, s.label),
    )

    accepted: list[Span] = []
    for candidate in ranked:
        if any(candidate.overlaps(existing) for existing in accepted):
            continue
        accepted.append(candidate)

    accepted.sort(key=lambda s: s.start)
    return accepted

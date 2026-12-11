# SPDX-License-Identifier: GPL-3.0-or-later
"""Base types and interface for Hammo detectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Span:
    """A detected sensitive span within a text string."""

    start: int
    end: int
    label: str
    score: float = 1.0

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"Invalid span bounds: ({self.start}, {self.end})")
        if not self.label or not self.label.strip():
            raise ValueError("Span label must be a non-empty string")
        if not (0.0 <= self.score <= 1.0):
            raise ValueError(f"Span score must be in [0.0, 1.0], got {self.score}")

    @property
    def length(self) -> int:
        return self.end - self.start

    def overlaps(self, other: Span) -> bool:
        return self.start < other.end and other.start < self.end


class Detector(ABC):
    """Interface implemented by all PII/secret detection engines."""

    name: str = "base"

    @abstractmethod
    def detect(self, text: str) -> list[Span]:
        """Return candidate spans found in `text`.

        Implementations may return overlapping spans; `hammo.merge.resolve_overlaps`
        handles deterministic conflict resolution downstream.
        """

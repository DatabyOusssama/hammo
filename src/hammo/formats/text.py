# SPDX-License-Identifier: GPL-3.0-or-later
"""Plain-text format helpers for Milestone 1."""

from __future__ import annotations

from pathlib import Path


def read_text_file(path: Path) -> str:
    """Read UTF-8 text from `path`."""
    return path.read_text(encoding="utf-8")


def write_text_file(path: Path, content: str) -> None:
    """Write UTF-8 text to `path`, creating parent directories if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")

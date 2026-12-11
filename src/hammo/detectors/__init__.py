# SPDX-License-Identifier: GPL-3.0-or-later
"""Detector plugins for Hammo."""

from hammo.detectors.base import Detector, Span
from hammo.detectors.regex_detector import RegexDetector

__all__ = ["Detector", "RegexDetector", "Span"]

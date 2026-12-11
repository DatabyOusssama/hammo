# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for RegexDetector and pluggable national-ID patterns."""

from pathlib import Path

from hammo.detectors.regex_detector import (
    RegexDetector,
    es_dni_check,
    iban_check,
    luhn_check,
)
from hammo.merge import resolve_overlaps


def test_detects_emails_urls_and_ips() -> None:
    text = (
        "Reach oussama.hammougua@example.com or visit https://portal.example.org/docs. "
        "Hosts: 192.0.2.10 and 2001:db8::1."
    )
    spans = resolve_overlaps(RegexDetector().detect(text))
    found = {(s.label, text[s.start : s.end]) for s in spans}

    assert ("EMAIL", "oussama.hammougua@example.com") in found
    assert ("URL", "https://portal.example.org/docs") in found
    assert ("IP", "192.0.2.10") in found
    assert ("IP", "2001:db8::1") in found


def test_luhn_and_iban_validation_rejects_invalid_numbers() -> None:
    assert luhn_check("4111111111111111") is True
    assert luhn_check("4111111111111112") is False
    assert luhn_check("0000000000000000") is False

    assert iban_check("DE89 3704 0044 0532 0130 00") is True
    assert iban_check("DE89 3704 0044 0532 0130 01") is False

    text = (
        "Valid card 4111-1111-1111-1111, bad card 4111-1111-1111-1112. "
        "Valid IBAN DE89370400440532013000, bad IBAN DE89370400440532013001."
    )
    spans = resolve_overlaps(RegexDetector().detect(text))
    found = [(s.label, text[s.start : s.end]) for s in spans]

    assert ("CREDIT_CARD", "4111-1111-1111-1111") in found
    assert ("CREDIT_CARD", "4111-1111-1111-1112") not in found
    assert ("IBAN", "DE89370400440532013000") in found
    assert ("IBAN", "DE89370400440532013001") not in found


def test_detects_phones_and_ignores_iso_dates() -> None:
    text = "Call +33 6 12 34 56 78 or (415) 555-0199 before 2026-06-15."
    spans = resolve_overlaps(RegexDetector().detect(text))
    phones = [text[s.start : s.end] for s in spans if s.label == "PHONE"]

    assert "+33 6 12 34 56 78" in phones
    assert "(415) 555-0199" in phones
    assert "2026-06-15" not in phones


def test_detects_prefix_and_high_entropy_secrets() -> None:
    text = (
        "token1=sk-demo-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c "
        "Authorization: Bearer Zx9K2mP7qR4tV8wX1yB5nC3jH6dF0sL2pQ9aW4eR8 "
        "uuid=550e8400-e29b-41d4-a716-446655440000"
    )
    spans = resolve_overlaps(RegexDetector().detect(text))
    secrets = [text[s.start : s.end] for s in spans if s.label == "API_KEY"]

    assert "sk-demo-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c" in secrets
    assert "Zx9K2mP7qR4tV8wX1yB5nC3jH6dF0sL2pQ9aW4eR8" in secrets
    assert "550e8400-e29b-41d4-a716-446655440000" not in secrets


def test_pluggable_national_id_patterns_and_custom_toml(tmp_path: Path) -> None:
    assert es_dni_check("12345678Z") is True
    assert es_dni_check("12345678A") is False

    custom_toml = tmp_path / "custom_ids.toml"
    custom_toml.write_text(
        '[[patterns]]\n'
        'id = "synthetic_badge"\n'
        'label = "BADGE_ID"\n'
        'regex = "\\\\bBADGE-[0-9]{6}\\\\b"\n'
        'score = 0.95\n'
        'checksum = "none"\n',
        encoding="utf-8",
    )

    text = "SSN 123-45-6789, DNI 12345678Z, bad DNI 12345678A, Badge BADGE-409123."
    detector = RegexDetector(pattern_files=[custom_toml])
    spans = resolve_overlaps(detector.detect(text))
    found = {(s.label, text[s.start : s.end]) for s in spans}

    assert ("NATIONAL_ID", "123-45-6789") in found
    assert ("NATIONAL_ID", "12345678Z") in found
    assert ("NATIONAL_ID", "12345678A") not in found
    assert ("BADGE_ID", "BADGE-409123") in found


def test_timestamps_are_not_misclassified_as_ipv6() -> None:
    text = "Meeting scheduled at 12:34:56 UTC on 2026-06-01."
    spans = resolve_overlaps(RegexDetector().detect(text))
    assert spans == []

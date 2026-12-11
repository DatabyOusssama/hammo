# SPDX-License-Identifier: GPL-3.0-or-later
"""Round-trip tests: restore(redact(x)) == x across synthetic fixtures."""

from pathlib import Path

from hammo.core import redact_text, restore_text

DATA_DIR = Path(__file__).resolve().parent / "data"


def test_roundtrip_all_synthetic_documents() -> None:
    fixtures = sorted(DATA_DIR.glob("*.txt"))
    assert fixtures, "Expected synthetic fixture files in tests/data/"

    for fixture in fixtures:
        original = fixture.read_text(encoding="utf-8")
        redacted = redact_text(original)

        # Ensure sensitive items were actually found in each synthetic fixture.
        assert redacted.counts_by_label, f"No findings in {fixture.name}"
        assert redacted.text != original

        # Verify none of the mapped original secrets remain in the redacted text.
        for entry in redacted.mapping.entries.values():
            assert entry.value not in redacted.text

        restored = restore_text(redacted.text, redacted.mapping)
        assert restored.text == original, f"Round-trip mismatch for {fixture.name}"


def test_roundtrip_no_findings_returns_unchanged_text() -> None:
    plain = "This sentence contains no structured identifiers or credentials."
    redacted = redact_text(plain)
    assert redacted.text == plain
    assert redacted.counts_by_label == {}
    restored = restore_text(redacted.text, redacted.mapping)
    assert restored.text == plain

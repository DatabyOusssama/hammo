# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests verifying deterministic placeholder reuse within a document."""

from hammo.core import redact_text, restore_text


def test_same_value_always_maps_to_same_placeholder() -> None:
    text = (
        "Primary: oussama.hammougua@example.com. "
        "Backup: hajar@example.org. "
        "CC: oussama.hammougua@example.com again, and oussama.hammougua@example.com once more."
    )
    result = redact_text(text)

    assert result.text.count("[[EMAIL_1]]") == 3
    assert result.text.count("[[EMAIL_2]]") == 1
    assert result.counts_by_label == {"EMAIL": 4}
    assert result.mapping.entries["[[EMAIL_1]]"].value == "oussama.hammougua@example.com"
    assert result.mapping.entries["[[EMAIL_1]]"].count == 3
    assert restore_text(result.text, result.mapping).text == text

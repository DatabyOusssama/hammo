# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests verifying restore tolerates realistic LLM placeholder mangling."""

from hammo.core import restore_text
from hammo.mapping import PlaceholderMap


def _sample_map() -> PlaceholderMap:
    mapping = PlaceholderMap()
    mapping.get_or_create("PERSON", "Oussama Hammougua")
    mapping.get_or_create("EMAIL", "oussama.hammougua@example.com")
    mapping.get_or_create("API_KEY", "sk-demo-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c")
    return mapping


def test_restore_handles_case_spacing_and_bracket_mangling() -> None:
    mapping = _sample_map()
    mangled = (
        "Hello [[person_1]], we emailed [[ EMAIL 1 ]] and also [email-1]. "
        "Please rotate API KEY 1 and check [ [Person 1] ]."
    )
    restored = restore_text(mangled, mapping)
    assert restored.text == (
        "Hello Oussama Hammougua, we emailed oussama.hammougua@example.com and also oussama.hammougua@example.com. "
        "Please rotate sk-demo-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c and check Oussama Hammougua."
    )


def test_restore_handles_possessives_inside_and_outside_brackets() -> None:
    mapping = _sample_map()
    mangled = (
        "[[PERSON_1]]'s contract and [[person_1's]] invoice and "
        "[PERSON_1’s] signature and PERSON_1's address."
    )
    restored = restore_text(mangled, mapping)
    assert restored.text == (
        "Oussama Hammougua's contract and Oussama Hammougua's invoice and "
        "Oussama Hammougua’s signature and Oussama Hammougua's address."
    )


def test_restore_does_not_partially_match_higher_numbered_tokens() -> None:
    mapping = _sample_map()
    text = "Keep [[PERSON_10]] and PERSON_10 untouched while restoring [[PERSON_1]]."
    restored = restore_text(text, mapping)
    assert restored.text == "Keep [[PERSON_10]] and PERSON_10 untouched while restoring Oussama Hammougua."

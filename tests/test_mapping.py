# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for PlaceholderMap persistence, 0600 permissions, and encryption."""

from pathlib import Path
import stat

import pytest

from hammo.mapping import (
    MapDecryptionError,
    MapPassphraseRequiredError,
    PlaceholderMap,
    is_encrypted_map,
)


def test_map_saved_with_0600_permissions(tmp_path: Path) -> None:
    mapping = PlaceholderMap()
    mapping.get_or_create("EMAIL", "oussama.hammougua@example.com")

    map_path = tmp_path / "secret.hammo-map"
    # Pre-create with overly broad permissions to verify tightening to 0600.
    map_path.write_text("stale", encoding="utf-8")
    map_path.chmod(0o644)

    mapping.save(map_path)

    mode = stat.S_IMODE(map_path.stat().st_mode)
    assert mode == 0o600
    assert is_encrypted_map(map_path) is False

    loaded = PlaceholderMap.load(map_path)
    assert loaded.entries["[[EMAIL_1]]"].value == "oussama.hammougua@example.com"


def test_encrypted_map_roundtrip_and_wrong_passphrase(tmp_path: Path) -> None:
    mapping = PlaceholderMap()
    mapping.get_or_create("IBAN", "DE89370400440532013000")

    map_path = tmp_path / "encrypted.hammo-map"
    mapping.save(map_path, passphrase="correct-horse-battery-staple")

    assert stat.S_IMODE(map_path.stat().st_mode) == 0o600
    assert is_encrypted_map(map_path) is True
    assert "DE89370400440532013000" not in map_path.read_text(encoding="utf-8")

    with pytest.raises(MapPassphraseRequiredError):
        PlaceholderMap.load(map_path)

    with pytest.raises(MapDecryptionError):
        PlaceholderMap.load(map_path, passphrase="wrong-passphrase")

    loaded = PlaceholderMap.load(map_path, passphrase="correct-horse-battery-staple")
    assert loaded.entries["[[IBAN_1]]"].value == "DE89370400440532013000"

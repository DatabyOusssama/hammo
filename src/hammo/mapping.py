# SPDX-License-Identifier: GPL-3.0-or-later
"""Placeholder mapping creation, serialization, 0600 permissions, and optional encryption."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAP_VERSION = 1
PBKDF2_ITERATIONS = 600_000


class MapError(Exception):
    """Base error for placeholder map operations."""


class MapPassphraseRequiredError(MapError):
    """Raised when loading an encrypted map without supplying a passphrase."""


class MapDecryptionError(MapError):
    """Raised when a map cannot be decrypted with the provided passphrase."""


@dataclass(slots=True)
class MappingEntry:
    """Single original-value <-> placeholder record."""

    placeholder: str
    label: str
    value: str
    count: int = 0


def _derive_fernet_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def _write_private_bytes(path: Path, payload: bytes) -> None:
    """Create or overwrite `path` directly with 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
    finally:
        # Ensure 0600 even if the file already existed with broader permissions.
        os.chmod(path, 0o600)


def is_encrypted_map(path: Path) -> bool:
    """Inspect a `.hammo-map` file and return True if its payload is encrypted."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MapError(f"Invalid map file {path}: {exc}") from exc
    return bool(isinstance(data, dict) and data.get("encrypted") is True)


@dataclass
class PlaceholderMap:
    """Bidirectional placeholder mapping for a single redaction session."""

    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    entries: dict[str, MappingEntry] = field(default_factory=dict)
    _value_index: dict[str, str] = field(default_factory=dict, repr=False)
    _label_counters: dict[str, int] = field(default_factory=dict, repr=False)

    def get_or_create(self, label: str, value: str) -> str:
        """Return a stable placeholder like `[[EMAIL_1]]` for `value`."""
        normalized_label = label.strip().upper().replace(" ", "_")
        existing = self._value_index.get(value)
        if existing is not None:
            self.entries[existing].count += 1
            return existing

        next_num = self._label_counters.get(normalized_label, 0) + 1
        self._label_counters[normalized_label] = next_num
        placeholder = f"[[{normalized_label}_{next_num}]]"

        self.entries[placeholder] = MappingEntry(
            placeholder=placeholder,
            label=normalized_label,
            value=value,
            count=1,
        )
        self._value_index[value] = placeholder
        return placeholder

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": MAP_VERSION,
            "created_at": self.created_at,
            "entries": {
                placeholder: {
                    "label": entry.label,
                    "value": entry.value,
                    "count": entry.count,
                }
                for placeholder, entry in self.entries.items()
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PlaceholderMap:
        if data.get("version") != MAP_VERSION:
            raise MapError(f"Unsupported map version: {data.get('version')!r}")
        mapping = cls(created_at=str(data.get("created_at", "")))
        raw_entries = data.get("entries", {})
        if not isinstance(raw_entries, dict):
            raise MapError("Map 'entries' field must be an object")

        for placeholder, info in raw_entries.items():
            label = str(info["label"]).upper()
            value = str(info["value"])
            count = int(info.get("count", 1))
            mapping.entries[placeholder] = MappingEntry(
                placeholder=placeholder,
                label=label,
                value=value,
                count=count,
            )
            mapping._value_index[value] = placeholder
            stem = placeholder.strip("[]")
            if "_" in stem:
                prefix, _, suffix = stem.rpartition("_")
                if suffix.isdigit():
                    mapping._label_counters[prefix] = max(
                        mapping._label_counters.get(prefix, 0),
                        int(suffix),
                    )
        return mapping

    def save(self, path: Path, passphrase: str | None = None) -> None:
        """Persist the map to `path` with mode 0600 (optionally encrypted)."""
        plaintext = json.dumps(self.to_dict(), indent=2, ensure_ascii=False).encode("utf-8")
        if passphrase is not None:
            if not passphrase:
                raise MapError("Passphrase cannot be empty when encryption is enabled")
            salt = os.urandom(16)
            key = _derive_fernet_key(passphrase, salt, PBKDF2_ITERATIONS)
            token = Fernet(key).encrypt(plaintext).decode("ascii")
            envelope = {
                "version": MAP_VERSION,
                "encrypted": True,
                "kdf": "pbkdf2-sha256",
                "iterations": PBKDF2_ITERATIONS,
                "salt": base64.b64encode(salt).decode("ascii"),
                "token": token,
            }
            payload = json.dumps(envelope, indent=2).encode("utf-8")
        else:
            payload = plaintext
        _write_private_bytes(path, payload)

    @classmethod
    def load(cls, path: Path, passphrase: str | None = None) -> PlaceholderMap:
        """Load a map from `path`, decrypting it if protected by a passphrase."""
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MapError(f"Failed to read map file {path}: {exc}") from exc

        if not isinstance(raw, dict):
            raise MapError(f"Malformed map file {path}")

        if raw.get("encrypted") is True:
            if not passphrase:
                raise MapPassphraseRequiredError(
                    f"Map file {path} is encrypted; provide a passphrase."
                )
            try:
                salt = base64.b64decode(raw["salt"])
                iterations = int(raw.get("iterations", PBKDF2_ITERATIONS))
                key = _derive_fernet_key(passphrase, salt, iterations)
                decrypted = Fernet(key).decrypt(str(raw["token"]).encode("ascii"))
                decoded = json.loads(decrypted.decode("utf-8"))
            except (KeyError, ValueError, InvalidToken, json.JSONDecodeError) as exc:
                raise MapDecryptionError("Incorrect passphrase or corrupted encrypted map.") from exc
            return cls.from_dict(decoded)

        return cls.from_dict(raw)

# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI tests for `hammo redact` and `hammo restore`."""

from pathlib import Path
import stat

from typer.testing import CliRunner

from hammo.cli import app

runner = CliRunner()


def test_cli_redact_and_restore_files(tmp_path: Path) -> None:
    src = tmp_path / "contract.txt"
    src.write_text(
        "Contact oussama.hammougua@example.com or IBAN DE89370400440532013000.\n",
        encoding="utf-8",
    )

    redact_res = runner.invoke(app, ["redact", str(src)])
    assert redact_res.exit_code == 0, redact_res.output

    clean_path = tmp_path / "contract.clean.txt"
    map_path = tmp_path / "contract.hammo-map"
    assert clean_path.exists()
    assert map_path.exists()
    assert stat.S_IMODE(map_path.stat().st_mode) == 0o600
    assert "Warning:" in redact_res.output

    clean_text = clean_path.read_text(encoding="utf-8")
    assert "[[EMAIL_1]]" in clean_text
    assert "[[IBAN_1]]" in clean_text

    # Simulate an LLM response referencing the placeholders with slight mangling.
    reply_path = tmp_path / "answer.txt"
    reply_path.write_text("Reply to [email_1] regarding [[IBAN 1]].\n", encoding="utf-8")

    restore_res = runner.invoke(
        app, ["restore", str(reply_path), "--map", str(map_path)]
    )
    assert restore_res.exit_code == 0, restore_res.output

    restored_path = tmp_path / "answer.restored.txt"
    assert restored_path.read_text(encoding="utf-8") == (
        "Reply to oussama.hammougua@example.com regarding DE89370400440532013000.\n"
    )


def test_cli_stdin_stdout_pipeline(tmp_path: Path) -> None:
    map_path = tmp_path / "pipe.hammo-map"
    payload = "Send alert to ops@example.org from 192.0.2.55.\n"

    redact_res = runner.invoke(
        app,
        ["redact", "-", "--map-out", str(map_path)],
        input=payload,
        catch_exceptions=False,
    )
    assert redact_res.exit_code == 0
    assert "[[EMAIL_1]]" in redact_res.stdout
    assert "[[IP_1]]" in redact_res.stdout

    restore_res = runner.invoke(
        app,
        ["restore", "-", "--map", str(map_path)],
        input="Notified [[EMAIL_1]] at [[IP_1]].\n",
        catch_exceptions=False,
    )
    assert restore_res.exit_code == 0
    assert "Notified ops@example.org at 192.0.2.55." in restore_res.stdout


def test_cli_encrypted_map_with_passphrase_env(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HAMMO_TEST_PASS", "super-secret-passphrase")
    src = tmp_path / "secret.txt"
    src.write_text("Key: sk-demo-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c\n", encoding="utf-8")

    res1 = runner.invoke(
        app, ["redact", str(src), "--passphrase-env", "HAMMO_TEST_PASS"]
    )
    assert res1.exit_code == 0, res1.output

    clean_path = tmp_path / "secret.clean.txt"
    map_path = tmp_path / "secret.hammo-map"
    assert "sk-demo-" not in map_path.read_text(encoding="utf-8")

    res2 = runner.invoke(
        app,
        [
            "restore",
            str(clean_path),
            "--map",
            str(map_path),
            "--passphrase-env",
            "HAMMO_TEST_PASS",
        ],
    )
    assert res2.exit_code == 0, res2.output
    restored_path = tmp_path / "secret.clean.restored.txt"
    assert restored_path.read_text(encoding="utf-8") == src.read_text(encoding="utf-8")

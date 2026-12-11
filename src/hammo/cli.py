# SPDX-License-Identifier: GPL-3.0-or-later
"""Typer CLI entrypoint for Hammo."""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Annotated, Optional

import typer

from hammo import __version__
from hammo.core import HONEST_WARNING, redact_text, restore_text
from hammo.detectors.regex_detector import RegexDetector
from hammo.formats.text import read_text_file, write_text_file
from hammo.mapping import (
    MapDecryptionError,
    MapError,
    MapPassphraseRequiredError,
    PlaceholderMap,
    is_encrypted_map,
)

app = typer.Typer(
    name="hammo",
    help="Local-first, reversible personal data redaction and restoration.",
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"hammo {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Show Hammo version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Hammo CLI root."""


def _default_clean_path(input_path: Path) -> Path:
    suffix = input_path.suffix or ".txt"
    return input_path.with_name(f"{input_path.stem}.clean{suffix}")


def _default_restored_path(input_path: Path) -> Path:
    suffix = input_path.suffix or ".txt"
    return input_path.with_name(f"{input_path.stem}.restored{suffix}")


def _default_map_path(input_path: Path) -> Path:
    return input_path.with_suffix(".hammo-map")


def _resolve_redact_passphrase(encrypt: bool, passphrase_env: str | None) -> str | None:
    if passphrase_env:
        env_val = os.environ.get(passphrase_env)
        if not env_val:
            typer.echo(
                f"Error: environment variable {passphrase_env!r} is unset or empty.",
                err=True,
            )
            raise typer.Exit(code=1)
        return env_val
    if encrypt:
        return typer.prompt(
            "Passphrase for map encryption",
            hide_input=True,
            confirmation_prompt=True,
        )
    return None


def _resolve_load_passphrase(map_path: Path, passphrase_env: str | None) -> str | None:
    if not is_encrypted_map(map_path):
        return None
    if passphrase_env:
        env_val = os.environ.get(passphrase_env)
        if env_val:
            return env_val
    return typer.prompt("Map passphrase", hide_input=True)


def _print_redaction_summary(counts: dict[str, int], map_path: Path) -> None:
    if not counts:
        typer.echo("Detected 0 structured items.", err=True)
    else:
        total = sum(counts.values())
        typer.echo(f"Detected {total} item(s) across {len(counts)} category(ies):", err=True)
        for label, count in counts.items():
            typer.echo(f"  - {label}: {count}", err=True)
    typer.echo(f"Saved map (0600): {map_path}", err=True)
    typer.echo(HONEST_WARNING, err=True)


@app.command()
def redact(
    input_file: Annotated[
        Optional[Path],
        typer.Argument(
            help="Path to input .txt file, or '-' / omitted to read from stdin."
        ),
    ] = None,
    out: Annotated[
        Optional[Path],
        typer.Option(
            "--out",
            "-o",
            help="Output path for redacted text (defaults to <name>.clean.txt, or stdout for stdin).",
        ),
    ] = None,
    map_out: Annotated[
        Optional[Path],
        typer.Option(
            "--map-out",
            "-m",
            help="Path for the secret .hammo-map file (defaults to <name>.hammo-map).",
        ),
    ] = None,
    encrypt: Annotated[
        bool,
        typer.Option(
            "--encrypt",
            "-e",
            help="Encrypt the .hammo-map file with a passphrase.",
        ),
    ] = False,
    passphrase_env: Annotated[
        Optional[str],
        typer.Option(
            "--passphrase-env",
            help="Read encryption passphrase from this environment variable (implies --encrypt).",
        ),
    ] = None,
    patterns: Annotated[
        Optional[list[Path]],
        typer.Option(
            "--patterns",
            "-p",
            help="Additional pluggable TOML pattern files for national IDs or custom rules.",
        ),
    ] = None,
) -> None:
    """Detect structured personal data locally and replace with reversible placeholders."""
    from_stdin = input_file is None or str(input_file) == "-"

    if from_stdin:
        text = sys.stdin.read()
        target_map = map_out or Path("hammo.hammo-map")
        to_stdout = out is None or str(out) == "-"
    else:
        assert input_file is not None
        if not input_file.exists():
            typer.echo(f"Error: input file not found: {input_file}", err=True)
            raise typer.Exit(code=1)
        text = read_text_file(input_file)
        target_map = map_out or _default_map_path(input_file)
        to_stdout = out is not None and str(out) == "-"
        if out is None:
            out = _default_clean_path(input_file)

    if patterns:
        for pat_path in patterns:
            if not pat_path.exists():
                typer.echo(f"Error: pattern file not found: {pat_path}", err=True)
                raise typer.Exit(code=1)

    passphrase = _resolve_redact_passphrase(encrypt, passphrase_env)
    detector = RegexDetector(pattern_files=patterns)
    result = redact_text(text, detectors=(detector,))

    try:
        result.mapping.save(target_map, passphrase=passphrase)
    except MapError as exc:
        typer.echo(f"Error saving map: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if to_stdout:
        sys.stdout.write(result.text)
    else:
        assert out is not None
        write_text_file(out, result.text)
        typer.echo(f"Wrote redacted text: {out}", err=True)

    _print_redaction_summary(result.counts_by_label, target_map)


@app.command()
def restore(
    input_file: Annotated[
        Optional[Path],
        typer.Argument(
            help="Path to text containing placeholders, or '-' / omitted to read from stdin."
        ),
    ] = None,
    map_file: Annotated[
        Path,
        typer.Option(
            "--map",
            "-m",
            help="Path to the .hammo-map file generated during redaction.",
        ),
    ] = ...,
    out: Annotated[
        Optional[Path],
        typer.Option(
            "--out",
            "-o",
            help="Output path for restored text (defaults to <name>.restored.txt, or stdout for stdin).",
        ),
    ] = None,
    passphrase_env: Annotated[
        Optional[str],
        typer.Option(
            "--passphrase-env",
            help="Read decryption passphrase from this environment variable.",
        ),
    ] = None,
) -> None:
    """Restore original values from a .hammo-map file into returned text."""
    if not map_file.exists():
        typer.echo(f"Error: map file not found: {map_file}", err=True)
        raise typer.Exit(code=1)

    from_stdin = input_file is None or str(input_file) == "-"
    if from_stdin:
        text = sys.stdin.read()
        to_stdout = out is None or str(out) == "-"
    else:
        assert input_file is not None
        if not input_file.exists():
            typer.echo(f"Error: input file not found: {input_file}", err=True)
            raise typer.Exit(code=1)
        text = read_text_file(input_file)
        to_stdout = out is not None and str(out) == "-"
        if out is None:
            out = _default_restored_path(input_file)

    try:
        passphrase = _resolve_load_passphrase(map_file, passphrase_env)
        mapping = PlaceholderMap.load(map_file, passphrase=passphrase)
    except (MapPassphraseRequiredError, MapDecryptionError, MapError) as exc:
        typer.echo(f"Error loading map: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    result = restore_text(text, mapping)

    if to_stdout:
        sys.stdout.write(result.text)
    else:
        assert out is not None
        write_text_file(out, result.text)
        typer.echo(f"Wrote restored text: {out}", err=True)

    typer.echo(f"Restored {result.replacements} placeholder occurrence(s).", err=True)

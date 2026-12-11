# Contributing to Hammo

Thank you for helping improve Hammo!

## Principles

1. **Offline by default:** Never add runtime network calls, telemetry, update checks, or cloud API integrations. Model downloads must only occur inside an explicit `hammo models fetch` command.
2. **Free software only:** Hammo is licensed under `GPL-3.0-or-later`. Do not introduce proprietary dependencies or non-free model requirements. Every source file must start with:
   `# SPDX-License-Identifier: GPL-3.0-or-later`
3. **Never overclaim safety:** Avoid UI copy, docstrings, or logs claiming output is "anonymous", "100% redacted", or "safe".
4. **Synthetic test data only:** Never commit real personal data, real API keys, or confidential documents in `tests/` or `examples/`. Use clearly synthetic fixtures (RFC 2606 domains like `example.com`, test IBANs, Luhn test cards).

## Development Setup

```bash
uv sync
uv run pytest
```

## Adding National ID Patterns

Pattern files use TOML (`src/hammo/detectors/patterns/national_ids.toml`). Every new pattern must include:
- A clear `id`, `label`, and `description`
- A bounded regex that avoids catastrophic backtracking
- An optional `checksum` validator name if the ID format supports mathematical validation
- Both positive and negative test cases in `tests/test_regex_detector.py`

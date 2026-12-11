# Hammo

**Local-first, reversible personal data redaction for text, documents, and images.**

Hammo detects personal and sensitive data entirely on your machine, replaces each unique value with a stable placeholder (`[[EMAIL_1]]`, `[[IBAN_1]]`, `[[PERSON_1]]`, ...), and stores the mapping locally so you can restore the original values after sending the cleaned text elsewhere (for example, to an external chatbot or translation tool).

- **100% offline at runtime:** Zero network calls, zero telemetry, zero cloud APIs.
- **Reversible & coherent:** The same value always maps to the same placeholder within a document.
- **LLM-resilient restore:** Tolerates casing changes, whitespace shifts inside brackets, dropped brackets, and possessives (`PERSON_1's`).
- **Free software:** Licensed under `GPL-3.0-or-later`.

---

## Architecture

```
  Input (.txt / stdin)
         │
         ▼
  ┌──────────────────────────────────────────────────────┐
  │  Format Reader (formats/text.py)                     │
  └─────────────────────────┬────────────────────────────┘
                            │ plain text
                            ▼
  ┌──────────────────────────────────────────────────────┐
  │  Detectors (detectors/base.py)                       │
  │   ├─ Regex & Checksum (detectors/regex_detector.py)  │
  │   │   └─ Pluggable national IDs (patterns/*.toml)    │
  │   └─ [M2] Local NER (detectors/ner_detector.py)      │
  └─────────────────────────┬────────────────────────────┘
                            │ list[Span]
                            ▼
  ┌──────────────────────────────────────────────────────┐
  │  Span Merger (merge.py)                              │
  │  Resolves overlaps: longer span, then higher score   │
  └─────────────────────────┬────────────────────────────┘
                            │ non-overlapping spans
                            ▼
  ┌──────────────────────────────────────────────────────┐
  │  Core Pipeline (core.py) & Map Store (mapping.py)    │
  │   ├─ redact  ──► *.clean.txt  +  *.hammo-map (0600)  │
  │   └─ restore ◄── answer.txt   +  *.hammo-map         │
  └──────────────────────────────────────────────────────┘
```

---

## Installation

Hammo targets **Python 3.11+** and uses [uv](https://docs.astral.sh/uv/) for dependency and environment management.

```bash
git clone https://github.com/DatabyOusssama/hammo
cd hammo
uv sync
```

Run tests offline:

```bash
uv run pytest
```

---

## Usage (M1: Text & Streams)

### 1. Redact a text file

```bash
uv run hammo redact contract.txt
```

This creates:
- `contract.clean.txt` — the text with placeholders such as `[[EMAIL_1]]` and `[[IBAN_1]]`
- `contract.hammo-map` — the secret lookup table written with `0600` file permissions

You can also specify custom output paths:

```bash
uv run hammo redact contract.txt --out clean.txt --map-out secret.hammo-map
```

### 2. Protect the map with a passphrase

The `.hammo-map` file contains the real sensitive values. Encrypt it at rest with a passphrase (PBKDF2-HMAC-SHA256 + Fernet via `cryptography`):

```bash
uv run hammo redact contract.txt --encrypt
# Prompts securely for a passphrase (or pass --passphrase-env HAMMO_PASSPHRASE)
```

### 3. Restore placeholders in returned text

```bash
uv run hammo restore answer.txt --map contract.hammo-map
```

By default, `hammo restore` writes `answer.restored.txt`. If the map is encrypted, Hammo prompts for the passphrase (or reads `--passphrase-env`).

### 4. Pipe via stdin / stdout

```bash
cat examples/demo.txt | uv run hammo redact - --map-out demo.hammo-map > demo.clean.txt
cat llm_reply.txt | uv run hammo restore - --map demo.hammo-map > llm_reply.restored.txt
```

Note: When piping to `stdout`, Hammo prints the category summary and limitation warning to `stderr` so your piped output stays clean.

---

## Map File Security

Treat `.hammo-map` files with the same care as passwords or private keys:

- **Permissions:** Hammo creates `.hammo-map` files directly with mode `0600` (owner read/write only) to avoid exposing secrets on shared systems.
- **Encryption:** Pass `--encrypt` (or `--passphrase-env`) to encrypt the map contents using `cryptography.fernet.Fernet` derived via PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt).
- **Never commit maps:** `*.hammo-map` is listed in `.gitignore`, and you should delete map files once a workflow is finished.

---

## What Hammo Does NOT Guarantee

Hammo **does not** make a document "safe", "compliant", or "anonymous". Automated redaction is a risk-reduction aid, not a guarantee of privacy.

1. **Missed entities (false negatives):** Pattern rules and local models inevitably miss novel formats, typos, informal nicknames, obfuscated secrets, or entities in languages/scripts not covered by active patterns. In Milestone 1 (regex/checksum only), free-text person names, organizations, and street addresses are **not** detected yet.
2. **Context leaks:** Even when every name, email, and ID is replaced, surrounding prose can identify someone uniquely (for example, *"the sole pediatric neurosurgeon appointed in Reykjavik in 2019"* or proprietary deal terms).
3. **No protection against re-identification or linkability:** Combining multiple quasi-identifiers (dates, roles, amounts, rare events) or correlating placeholder structure across documents can allow an external recipient to re-identify individuals.
4. **No sanitization of downstream risks:** Hammo does not verify whether a prompt leaks confidential business logic, source code structure, or metadata inside external files.

Always review the redacted output yourself before sending it outside your trust boundary.

---

## Pluggable National ID Patterns

National ID rules live in TOML files (default: `src/hammo/detectors/patterns/national_ids.toml`). You can supply additional pattern files via `--patterns path/to/custom.toml` without editing Python code.

---

## Milestones

- **M0 (Done):** Project scaffolding, GPL-3.0-or-later license, architecture & honest limitations documentation, offline test harness.
- **M1 (Done):** Text redaction with regex/checksum detector (emails, phones, IBAN with MOD-97, credit cards with Luhn, IPs, URLs, API keys/high-entropy tokens, pluggable national IDs), stable `[[LABEL_N]]` mapping with `0600` permissions + optional encryption, tolerant LLM-mangled restore, `.txt` and stdin/stdout CLI.
- **M2 (Planned):** Local spaCy multilingual NER detector (`PERSON`, `ORG`, `LOC`), explicit `hammo models fetch`, `hammo scan`, and synthetic precision/recall evaluation.
- **M3 (Planned):** True content removal for PDFs (text layer + OCR for scanned pages) and images.
- **M4 (Planned):** `hammo clip` clipboard redaction workflow.

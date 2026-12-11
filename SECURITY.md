# Security Policy

## Threat Model & Sensitive Files

Hammo processes sensitive documents locally and produces `.hammo-map` files containing the mapping between placeholders and original personal data.

- `.hammo-map` files are created with `0600` permissions (`rw-------`).
- For stronger protection at rest, encrypt map files with `--encrypt` (PBKDF2-HMAC-SHA256 + Fernet via `cryptography`).
- Do not commit `.hammo-map` files to version control or store them in shared/world-readable directories.

## Reporting a Vulnerability

If you discover a security issue (for example, map file permission leaks, cryptographic flaws, regex denial-of-service / catastrophic backtracking, or accidental outbound network activity):

1. Do **not** open a public issue with sensitive details or real PII samples.
2. Contact the maintainers privately via the security contact listed in the repository settings (or open a private security advisory on the hosting forge).
3. Include a minimal synthetic reproduction case, expected behavior, and Hammo version.

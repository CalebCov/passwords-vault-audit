# passwords-vault-audit

Read-only Python CLI that audits password manager CSV exports for breached and reused passwords using Have I Been Pwned (HIBP) k-anonymity.

## Security Warning
CSV exports contain plaintext passwords. Keep exports out of cloud-synced folders, treat this tool as read-only, and note that deleting a file may not fully erase disk blocks.

## Usage
Run: PYTHONPATH=src python -m passwords_vault_audit --csv samples/fake_export.csv

Exit codes: 0 clean, 2 findings, 3 bad input, 4 incomplete (takes precedence over findings).

## Sample Output (Fake Data)
- Rows read: 4 | Entries audited: 3 | Unique passwords queried: 2 | Incomplete lookups: 0 | Bad/empty rows: 1
- [reused] row 3 (bank.example.org) | reuse=2 | breach_hits=0 | no match found in known breaches
- [reused] row 4 (shop.example.net) | reuse=2 | breach_hits=0 | no match found in known breaches
- [no_match_found] row 2 (mail.example.com) | reuse=1 | breach_hits=0 | no match found in known breaches
- Row 5: missing or blank password

## Privacy (k-Anonymity) & Design Choices
- SHA-1 is computed in memory solely for the range API; only the 5-character prefix is sent with Add-Padding: true and a custom User-Agent.
- Suffix comparison and 0-count padding filtering happen locally; passwords, full hashes, and raw rows are never printed or logged.
- Fail-closed lookups mark errors/malformed replies as not_checked, never "safe" or "no match found".
- Standard library + unittest only; redacted labels (row N (host)) by default; --include-details and --json supported.

## What This Tool Does NOT Do
- No compliance claims (no SOC 2, ISO 27001, PCI-DSS, or HIPAA assertions).
- Does not check MFA, passkeys, password entropy, rotate credentials, or securely wipe disk sectors.

# Secret handling (static + shared)

Static Mode B prioritizes **high-confidence secret patterns** and **never stores raw secret values** in findings.

## Patterns scanned (`analyzers/secrets.py`)

| Kind | Marker stored | Severity |
|------|---------------|----------|
| AWS access key ID (`AKIA…`) | `AKIA****************` | CRITICAL |
| PEM / private key header | `-----BEGIN *** PRIVATE KEY-----` | CRITICAL |
| `api_key` / `apikey` assignment | `api_key=<REDACTED>` | HIGH |

Caps: 20 hits per file, 100 hits per assessment. Binary-ish content (NUL in first 1 KiB) is skipped.

## Committed `.env` (`analyzers/config_hygiene.py`)

- Matches high-signal KEY names (`PASSWORD`, `API_KEY`, `DATABASE_URL`, …).
- Evidence stores `KEY=<REDACTED>` only.
- `.env.example` / `.sample` / `.template` are excluded from live-env detection.

## Redaction rules

- Findings must not retain full AWS keys, PEM bodies, API tokens, or `.env` values.
- Phase 1 evidence path (`redact_secrets` / lifecycle attach) still applies when assessments persist evidence.
- Tests assert known fixture secrets do not appear in evidence blobs.

## Operator response

1. Remove the material from the tree (and history if needed).
2. Rotate/revoke at the provider.
3. Prefer secret manager / env injection at runtime.
4. Re-run `assess-repo`; fingerprint should clear or move to PASS hygiene findings.

## Limits

- Heuristic scan ≠ exhaustive secret discovery (no entropy ML, no git-history crawl by default).
- PASS `static.secret.none` means “no high-confidence patterns in the bounded walk,” not a guarantee of a clean history.

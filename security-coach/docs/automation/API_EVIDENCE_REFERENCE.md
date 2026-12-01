# API evidence reference (Phase 15)

API probes emit standard findings plus sanitized evidence payloads.

## Typical fields

- `assessment_id` / check id / control mapping via check-map
- OpenAPI fingerprint (`fp`) and operation id/path/method (sanitized)
- Identity / role refs (never raw tokens)
- Expected vs observed authorization outcome
- HTTP status and response class (json / html / soft-404)
- Schema validation indicators (required-field omit sample; undocumented field *names*)
- Evidence strength / confidence / limitations / timestamp

## Never stored

- Passwords, API keys, bearer/refresh tokens, raw cookies
- Unredacted PII or full response bodies containing secrets

## Result policy

PASS / FAIL / MANUAL / BLOCKED / ERROR / N/A — same engine-wide policy. Inventory PASS means the specification was parsed and inventoried, not that the API is secure.

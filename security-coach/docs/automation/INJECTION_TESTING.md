# Injection testing (Phase 16)

Safe, bounded indicators only. Coach never executes attacker SQL, shell, or template code.

## Discovery

`security-coach inject discover openapi.json` lists parameters/body properties from the specification. Presence ≠ vulnerability.

## Dynamic probes

- **SQL:** harmless `'` (or configured `sql_probe`) — FAIL only with database error signatures on that probe.
- **NoSQL:** unexpected `$gt` property — rejection can PASS; acceptance alone is MANUAL.
- **Path:** `path_traversal_fixture` with synthetic allow/deny names — never reads host system files.
- **Command / SSTI dynamic execution proofs:** not implemented; use static rules + MANUAL.

HTTP 500 without SQL signatures is MANUAL, not FAIL.

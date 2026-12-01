# Phase 16 limitations

- Catalog chapter is **WSTG-INJT** (not historical INPV).
- No blind timing, UNION extraction, OS command execution, or SSTI RCE proofs.
- Interprocedural dataflow remains heuristic (`static.taint.http_to_sink`).
- Business-logic FAIL requires configured expected behavior.
- Replay limited to two synthetic requests.
- GraphQL / gRPC / XML/XPath deep engines not implemented.
- LDAP / format-string / many INJT cases remain MANUAL.

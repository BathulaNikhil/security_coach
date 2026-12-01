# Phase 20 — Controlled Patch Application & Isolated Verification

**Package:** 0.8.0  
**Schema:** v10 (`remediation_workspaces`, `patch_applications`)

## Principle

Approved patches may be applied **only** inside an isolated directory copy, and **only** with explicit `--confirm-apply`.

The original repository is never modified by Security Coach apply/cleanup.

`APPLIED_IN_ISOLATION_NOT_LIVE_VERIFIED` ≠ deployed ≠ live verified ≠ FIXED.

## Isolation mechanism

**Directory copy** under `SECURITY_COACH_WORKSPACES` (default: alongside the assessments DB).

Honest claims:

| Claim | Status |
|---|---|
| Separate directory | Yes |
| OS sandbox | **No** |
| Network restricted | **No** |
| Symlink escape rejection | Yes (source + apply) |

## Lifecycle

Workspace: `CREATING → READY → APPLYING → APPLIED | APPLY_FAILED → … → CLEANED`

Authorization layers (separate):

1. Reviewer **approval** of proposal  
2. Operator **confirm-apply** into a named workspace  

## Validation levels

1. Structural (default)  
2. Static (recorded limitation / recommend assess-repo)  
3. Focused tests — **NOT_RUN** or **BLOCKED** (no untrusted script exec)  
4. Build — disabled unless authorized; still **BLOCKED** by policy  
5. Security replay — Phase 18 comparison when requested  

## CLI / MCP

```text
security-coach workspace create --repo <path> [--assessment] [--patch]
security-coach workspace inspect|list|cleanup <id> --confirm-cleanup
security-coach patch preview <patch-id> --assessment <id>
security-coach patch apply <patch-id> --assessment <id> --workspace <id> --confirm-apply
security-coach remediate verify|report <remediation-id> --assessment <id>
```

## Deterministic expansions

- Simple Python SQL f-string → parameterized `query, _params = "...?", (var,)` when unambiguous  
- Cookie `set_cookie(...)` Secure/HttpOnly/SameSite when clearly absent  
- Narrow empty HSTS/XFO/nosniff string assignments  

Ambiguous patterns remain MANUAL_GUIDANCE.

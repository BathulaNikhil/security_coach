# Security Coach

**206-Point Website Security Assessment Toolkit** — 70-point checklist + 136 OWASP WSTG cases.

**Version:** `0.8.1` Beta · SQLite schema **v10** · scoring **risk-v1**

Interfaces: **CLI** + **Cursor MCP** only (no web dashboard). One shared assessment engine.

## Product intent (north star)

Security Coach is **defensive**: help you harden a site against attackers — not run offense.

1. Run the **full 206** (probes + guided Manual procedures).
2. For every **Fail / Manual / Blocked**, get a **how to fix** path (remediation + verify).
3. When **all 206 are Pass** (auto evidence or submitted Manual with evidence) → mark the assessment **Secured** for that snapshot.
4. You are responsible for only assessing apps **you own or maintain**. SSRF/metadata blocks stay on; optional `SECURITY_COACH_DENY_PRIVATE=1` tightens URL targets.

---

## Honest coverage (current)

| Layer | Count |
|-------|-------|
| Catalog controls | **206** |
| AUTOMATED / PARTIAL / MANUAL / UNSUPPORTED | **25 / 45 / 134 / 2** (feasibility honesty baseline; run `security-coach coverage --json` for live counts) |
| Automated probe plugins | **71** |
| Static rules with control links | see `security-coach coverage --by-engine` |

206 catalog entries are **not** 206 automated assessments. See `security-coach coverage --json` (axes A–I).

```bash
security-coach coverage --by-engine
security-coach catalog show checklist.1
security-coach matrix --write COVERAGE.md
```

---

## Quick start (0.8.1)

```bash
cd security-coach
python3.11 -m venv .venv
source .venv/Scripts/activate   # Git Bash on Windows
pip install -e .
security-coach doctor
security-coach assess-repo tests/fixtures/static_safe --mode auto --by quickstart
```

Copy `examples/config.example.env` and export any `SECURITY_COACH_*` overrides you need (DB path, `DENY_PRIVATE`, concurrency caps). **No secrets in env files** — credentials via CLI flags or local JSON only.

Operator walkthroughs: [docs/examples/workflows.md](docs/examples/workflows.md).

---

## How it works

```
Assess URL or repo (you authorize the target)
  → Safety checks (SSRF/metadata) → Probes + Manual guides (mode=full)
  → Fix queue (Fail → Blocked → Manual) → how-to-fix guidance
  → Verify / submit Manual → Badge Secured when 206 are Pass or N/A
```

Statuses: **Pass / Fail / N/A / Manual / Blocked / Error**.

**Badge:** `Secured` | `In progress` | `At risk` — see `meta.secured` / MCP `secured_status_tool`.

Gated modules return **Blocked** (not Pass) unless `--allow-authenticated` and credentials/roles are supplied.

---

## Install

```bash
cd security-coach
python3.11 -m venv .venv
source .venv/Scripts/activate   # Git Bash on Windows
pip install -e .
security-coach --help
```

---

## CLI

```bash
# Phase 8 — config / diagnostics / database (no secrets in output)
security-coach config
security-coach doctor
security-coach db backup --dest ./var/my-backup.db
security-coach db integrity
security-coach db restore ./var/my-backup.db --force   # after review

# Mode A — URL (dynamic)
security-coach assess-url http://127.0.0.1:8088/ --by you
security-coach assess http://127.0.0.1:8088/ --by you

# Mode B — repository (static, never executes target code)
security-coach assess-repo ./my-project --by you
security-coach assess-repo tests/fixtures/static_safe --mode auto --by you

# Mode C — combined
security-coach assess-project --repo ./my-project --url http://127.0.0.1:8088/ --by you

security-coach catalog validate
security-coach status <assessment-id>
security-coach fix-queue <assessment-id>
security-coach explain <assessment-id> <check_id>

# Authenticated / authz / API (lab or non-prod you maintain)
security-coach assess https://your.example --allow-authenticated \
  --auth-user test --auth-pass '***' \
  --login-url /api/login --logout-url /api/logout \
  --authz-protected-url /api/me \
  --role-a-json ./role-a.local.json --role-b-json ./role-b.local.json \
  --authz-object-url-template '/api/notes/{id}' --object-id-b note-b \
  --authz-admin-url /admin \
  --api-base https://your.example --api-protected-path /api/me --api-post-path /api/echo \
  --by you

security-coach matrix
security-coach manual pending <assessment-id>
security-coach report <id>
security-coach risk <assessment-id>
security-coach risk fix-priority <assessment-id>
security-coach verify <assessment-id>
security-coach verify regressions <assessment-id>
security-coach export <id> --format markdown
```

Never commit `*auth*.local.json` credential files.

Database operations: [docs/operations/backup-restore.md](docs/operations/backup-restore.md).

---

## Authorization model

| Surface | Model |
|---------|--------|
| **CLI** | No hostname allowlist ceremony — you choose the URL/repo; engine enforces scheme, metadata blocks, DNS pinning, and optional private-IP deny. |
| **MCP** | URL tools require `authorization_confirmed=true` (caller attestation). Trust your MCP host; see [docs/mcp/client-config.md](docs/mcp/client-config.md). |

This is **not** continuous monitoring. Phase 7 **verify** runs when you or MCP invoke it.

---

## Cursor MCP

**Coaching prompts:** versioned Prompt Library **1.0.0** (`security_coach.promptlib`) — registry, evidence rules, and MCP arg reference in [docs/prompts/PROMPT_LIBRARY.md](docs/prompts/PROMPT_LIBRARY.md) and [docs/mcp/prompt-reference.md](docs/mcp/prompt-reference.md).

```json
{
  "mcpServers": {
    "security-coach": {
      "command": "D:\\cybersecurity_practice\\security-coach\\.venv\\Scripts\\python.exe",
      "args": ["-m", "security_coach.mcp.server"],
      "cwd": "D:\\cybersecurity_practice\\security-coach"
    }
  }
}
```

Prefer `security_coach_*` tools (21 + 5 + 9 risk + 7 verification tools).  
Legacy names (`assess_url`, `fix_queue_tool`, …) still work.  
See [docs/mcp/client-config.md](docs/mcp/client-config.md) and [docs/mcp/tool-reference.md](docs/mcp/tool-reference.md).

`security_coach_assess_url` requires `authorization_confirmed=true` and accepts `profile`, `allow_api_probes`, `api_base` — same engines as CLI.

---

## Limitations (read before trusting output)

- Not **206/206 automated** live testing — bounded probes + static heuristics + Manual procedures.
- Static repo mode is **not** enterprise SAST depth.
- Verification is **on-demand**, not 24/7 production monitoring.

Full bounds: [LIMITATIONS.md](LIMITATIONS.md).

---

## Docs

Index: [docs/README.md](docs/README.md)

- [docs/prompts/PROMPT_LIBRARY.md](docs/prompts/PROMPT_LIBRARY.md) — MCP/CLI coaching prompts (v1.0.0)
- [LIMITATIONS.md](LIMITATIONS.md) — honest automation bounds
- [COVERAGE.md](COVERAGE.md) — catalog matrix (regenerate: `security-coach matrix --write COVERAGE.md`)
- [SECURITY.md](SECURITY.md) — scope, credentials, responsible use
- [CONTRIBUTING.md](CONTRIBUTING.md) — adding probes / mappings
- [docs/examples/workflows.md](docs/examples/workflows.md) — workflows A–J
- [docs/beta/PHASE23_BETA_PILOT.md](docs/beta/PHASE23_BETA_PILOT.md) — controlled Beta pilot plan
- [examples/demo_apps/](examples/demo_apps/) — authorized vuln/secure demos
- [docs/release/RELEASE_CHECKLIST.md](docs/release/RELEASE_CHECKLIST.md) — human release gates (**no auto-publish**)
- [docs/security/security-audit-phase8.md](docs/security/security-audit-phase8.md) — defensive self-review
- [docs/repository/](docs/repository/) — complete file inventory
- [docs/archive/](docs/archive/) — historical phase reports (not current SoT)
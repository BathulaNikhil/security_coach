# Security Coach

**206-Point Website Security Assessment Toolkit** — 70-point checklist + 136 OWASP WSTG cases.

Interfaces: **CLI** + **Cursor MCP** only (no web dashboard). One shared assessment engine.

---

## Honest coverage (current)

| Layer | Count |
|-------|-------|
| Automated probe plugins | **40** |
| Checklist-70 with ≥1 justified auto mapping | **14** (56 manual-only) |
| WSTG-136 with ≥1 justified auto mapping | **32** (104 manual-only) |

Forty probes do **not** fully automate 206 tests. Unmapped rows stay Manual / N/A until you run the procedure and submit a result.

Regenerate the matrix: `security-coach matrix --write COVERAGE.md`

---

## How it works

```
Authorize URL → ScopeGuard → Probes (unauth + gated modules)
            → Catalog mapping (70+136) → Manual guides (full mode)
            → Risk → SQLite → Report
```

Statuses: **Pass / Fail / N/A / Manual / Blocked / Error**.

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
# Unauthenticated assessment
security-coach assess https://your.example --authorize --by you
security-coach assess http://127.0.0.1:8088/ --authorize --allow-private --mode full --by you

# Authenticated / authz / API (lab or authorized non-prod)
security-coach assess https://your.example --authorize --allow-authenticated \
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
```

Never commit `*auth*.local.json` credential files.

---

## Cursor MCP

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

### MCP 206 workflow

| Tool | Purpose |
|------|---------|
| `catalog_stats_tool` | Confirm 70 + 136 = **206** |
| `assess_url` | Default `mode=full` + `compact=true` — probes + Manual guides |
| `assessment_coverage_tool` | Page all 206 row statuses for an assessment |
| `get_procedure_tool` | Instructions for `checklist.N` / `wstg.WSTG-…` |
| `list_pending_manual_tool` | Manual rows awaiting submit |
| `submit_manual_result_tool` | Record Pass/Fail/N/A/Blocked with evidence |
| `coverage_matrix_tool` | Implementation matrix (paginated) |
| `report_markdown_tool` | Markdown report |

`assess_url` also accepts `allow_authenticated`, `credentials`, `auth_config`, `roles`, `api_base` — same engine as CLI.

---

## Docs

- [LIMITATIONS.md](LIMITATIONS.md) — honest automation bounds
- [COVERAGE.md](COVERAGE.md) — catalog matrix
- [SECURITY.md](SECURITY.md) — scope, credentials, responsible use
- [CONTRIBUTING.md](CONTRIBUTING.md) — adding probes / mappings

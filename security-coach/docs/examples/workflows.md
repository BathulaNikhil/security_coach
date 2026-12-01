# Phase 8 operator workflows (A–J)

Copy-paste **Git Bash** examples for **local lab** and **authorized** targets only. Defaults assume you installed editable mode from `security-coach/` and activated `.venv`.

**Honesty:** These flows exercise the **206-control catalog** with bounded automation — not full commercial SAST and not 24/7 monitoring. Verification runs **when you invoke it**.

Prerequisites:

```bash
cd security-coach
python3.11 -m venv .venv
source .venv/Scripts/activate
pip install -e .
```

Optional: parent lab `secure-site` at `http://127.0.0.1:8088/` (`docker compose up` from repo root). URL steps skip gracefully if the port is down.

---

## A — Install smoke + diagnostics

```bash
security-coach --help
security-coach catalog validate
security-coach config
security-coach doctor
```

`doctor` prints JSON: package version (**0.8.0** Beta), public config, catalog totals (**206**), DB integrity. `db_missing` is OK before the first assessment.

---

## B — Coverage intelligence (axes A–I, not one fake %)

```bash
security-coach coverage --json | head -80
security-coach coverage --by-engine --json
security-coach matrix --write COVERAGE.md
security-coach catalog show checklist.1
```

Read `docs/architecture/coverage-reporting.md` — do not claim “206/206 automated.”

---

## C — Static repo assessment (fixture)

No code execution; offline rules only.

```bash
security-coach assess-repo tests/fixtures/static_safe --mode auto --by workflow-C
```

Capture `assessment_id` from stdout (first line or JSON if you use `--json` where supported).

Compare with the intentional vuln fixture when learning static signals (still local, authorized):

```bash
security-coach assess-repo tests/fixtures/vuln_repo --mode auto --by workflow-C-vuln
```

---

## D — Dynamic URL assessment (localhost pattern)

Only assess hosts **you maintain**. SSRF/metadata guards still apply.

```bash
# Lab stack (when running)
security-coach assess http://127.0.0.1:8088/ --mode auto --by workflow-D

# Alternate loopback form
security-coach assess-url http://localhost:8088/ --by workflow-D
```

Tighten for shared machines:

```bash
export SECURITY_COACH_DENY_PRIVATE=0   # already default for lab
# export SECURITY_COACH_DENY_PRIVATE=1  # block private/loopback when needed
```

---

## E — Combined project (repo + URL)

```bash
security-coach assess-project \
  --repo tests/fixtures/static_safe \
  --url http://127.0.0.1:8088/ \
  --mode auto \
  --by workflow-E
```

Combined mode reports partial engine overlap honestly — not every control gets live + static evidence in one pass.

---

## F — Triage an assessment

Replace `<id>` with your `assessment_id`.

```bash
security-coach status <id>
security-coach fix-queue <id>
security-coach explain <id> checklist.2
security-coach manual pending <id>
security-coach evidence <id> --json
```

---

## G — Risk intelligence (risk-v1)

```bash
security-coach risk <id>
security-coach risk fix-priority <id>
```

Scoring is **defensive prioritization**, not exploit chaining. See `docs/security/risk-scoring.md`.

---

## H — Verification (on-demand, not continuous monitoring)

```bash
security-coach verify <id>
security-coach verify regressions <id>
```

Requires stored findings/evidence from prior assessments. Does **not** start a background watcher.

---

## I — Export and report

```bash
security-coach report <id>
security-coach export <id> --format markdown > report-<id>.md
security-coach export <id> --format json > report-<id>.json
```

---

## J — Database backup / integrity

Before upgrades or manual `var/` experiments:

```bash
security-coach db backup --dest ./var/workflow-J-backup.db
security-coach db integrity
```

Details: [docs/operations/backup-restore.md](../operations/backup-restore.md).

---

## MCP parity (optional)

Configure Cursor per `docs/mcp/client-config.md`. For URL assessment tools, pass **`authorization_confirmed: true` only when you may test the target** — that is caller-attested trust in the MCP host, not a network allowlist.

```bash
python -m security_coach.mcp.server   # stdio smoke — should start without traceback
```

See `examples/mcp-client.example.json` for a template client block.

---

## Secure takeaway

Run **C + D** on lab fixtures first, then **H** after you change something you own. Keep backups (**J**) before touching `var/assessments.db`. Never treat a green badge as proof that all **206** controls were fully automated.
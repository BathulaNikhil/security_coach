# Prompt inventory — discovery results

Discovery for the Prompt Library 1.0.0 upgrade. Automated hints: `var/_prompt_discovery.sh` (ripgrep over `src`, `tests`, `docs`).

---

## Before (pre-`promptlib`)

| Location | What lived there |
|----------|------------------|
| `src/security_coach/prompts.py` | Thin module: a few string builders (`harden_finding`, `next_gap`, `run_206_assessment`) with minimal structure |
| `src/security_coach/mcp/server.py` | MCP `@mcp.prompt()` handlers with **inline** prompt text or direct calls into the thin `prompts` helpers |
| Docs | No dedicated `docs/prompts/`; coaching behavior was implicit in MCP usage and README |

Problems addressed:

- Duplicated or drifting instructions vs MCP tool names
- No version stamp or registry of coaching workflows
- No validation for required prompt variables
- No single place for evidence-integrity rules across coaches

---

## After (Prompt Library 1.0.0)

| Location | What lives there now |
|----------|----------------------|
| `src/security_coach/promptlib/` | Versioned package: registry, validation, shared principles, 10 coach modules, tool/CLI truth tables |
| `src/security_coach/prompts.py` | **Shim only** — re-exports `harden_finding`, `next_gap`, `run_206_assessment` from `promptlib` |
| `src/security_coach/mcp/server.py` | Thin `@mcp.prompt()` adapters → `promptlib` builders + `server_instructions()` |
| `tests/unit/test_promptlib.py` | Render, validation, tool parity, legacy shim, CLI command existence |
| `docs/prompts/` | Architecture + this inventory |
| `docs/mcp/prompt-reference.md` | MCP prompt parameter reference |

---

## MCP prompts registered (13)

Same names as `registry.list_prompt_ids()`:

1. `harden_finding`
2. `next_gap`
3. `run_206_assessment`
4. `finding_coach`
5. `next_gap_coach`
6. `remediation_coach`
7. `assessment_coach`
8. `verification_coach`
9. `risk_coach`
10. `coverage_coach`
11. `report_coach`
12. `secured_journey`
13. `cli_coach`

---

## Prompt-related files (source)

### Package (`src/security_coach/promptlib/`) — **NEW**

| File | Role |
|------|------|
| `__init__.py` | Public exports, `render_prompt`, manifest helpers |
| `version.py` | `PROMPT_LIBRARY_VERSION = "1.0.0"` |
| `registry.py` | `PROMPT_REGISTRY` |
| `validation.py` | Required vars + `render_prompt` |
| `base.py` | `PromptContext`, `compose_prompt` |
| `security_principles.py` | Shared mandatory instructions |
| `contracts.py` | Output section contracts |
| `tool_names.py` | Canonical MCP tool lists |
| `cli_commands.py` | CLI tree for prompts |
| `mcp_coach.py` | `server_instructions()` |
| `finding_coach.py` | Finding + legacy `harden_finding` |
| `next_gap_coach.py` | Next gap + legacy `next_gap` |
| `assessment_coach.py` | Assessment + `build_run_206_assessment` |
| `remediation_coach.py` | Remediation workflow |
| `verification_coach.py` | Verification / regression |
| `risk_coach.py` | Risk intelligence |
| `coverage_coach.py` | Coverage honesty |
| `report_coach.py` | Reporting |
| `secured_journey.py` | Secured badge journey |
| `cli_coach.py` | CLI-only coaching |
| `README.md` | Developer quick reference |

### Shim + server

| File | Role |
|------|------|
| `src/security_coach/prompts.py` | Legacy import compatibility |
| `src/security_coach/mcp/server.py` | MCP prompt + tool registration |

### Tests

| File | Role |
|------|------|
| `tests/unit/test_promptlib.py` | Prompt library unit tests |

### Docs — **NEW / updated**

| File | Role |
|------|------|
| `docs/prompts/PROMPT_LIBRARY.md` | Architecture and policy |
| `docs/prompts/PROMPT_INVENTORY.md` | This discovery note |
| `docs/mcp/prompt-reference.md` | MCP args |
| `docs/repository/SECURITY_COACH_COMPLETE_FILE_INVENTORY.md` | Full tree inventory |
| `docs/repository/security_coach_file_inventory.json` | Machine-readable inventory |

### Maintainer scripts

| File | Role |
|------|------|
| `var/_prompt_discovery.sh` | Ripgrep discovery helper |
| `docs/repository/generate_file_inventory.py` | Regenerate repository inventory |

---

## Other files mentioning prompts (non-promptlib)

Ripgrep hits include README, CHANGELOG (post-upgrade), architecture notes, and MCP docs — they **reference** prompts but do not define template text. Template text lives only under `promptlib/` after 1.0.0.

---

## Regenerate discovery / inventory

```bash
cd security-coach
bash var/_prompt_discovery.sh
.venv/Scripts/python.exe docs/repository/generate_file_inventory.py
```

See also [PROMPT_LIBRARY.md](./PROMPT_LIBRARY.md).
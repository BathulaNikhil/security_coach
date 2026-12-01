# Security Coach Prompt Library

**ID:** `security-coach-promptlib` · **Version:** `1.0.0` (`PROMPT_LIBRARY_VERSION`)

The prompt library is the single source of coaching templates for MCP hosts and programmatic callers. Assessment truth always comes from Security Coach CLI/MCP **tools** and services — prompts only structure how an AI client should invoke them.

---

## Architecture

```text
┌─────────────────────────────────────────────────────────────────┐
│  MCP host (Cursor, other stdio clients)                         │
│    FastMCP instructions ← mcp_coach.server_instructions()       │
│    @mcp.prompt() adapters      ← mcp/server.py (thin wrappers)  │
└───────────────────────────────┬─────────────────────────────────┘
                                │ calls builders
┌───────────────────────────────▼─────────────────────────────────┐
│  security_coach.promptlib                                       │
│    registry.PROMPT_REGISTRY  — prompt_id → builder              │
│    validation.render_prompt    — required vars + validation     │
│    *\_coach.py                 — workflow-specific bodies         │
│    base.compose_prompt         — shared header + principles       │
│    tool_names / cli_commands   — canonical tool + CLI truth       │
│    security_principles         — evidence / defensive rules       │
└───────────────────────────────┬─────────────────────────────────┘
                                │ does NOT assess
┌───────────────────────────────▼─────────────────────────────────┐
│  AssessmentService + engines (unchanged boundary)               │
└─────────────────────────────────────────────────────────────────┘
```

| Module | Role |
|--------|------|
| `version.py` | `PROMPT_LIBRARY_VERSION`, `PROMPT_LIBRARY_ID` |
| `registry.py` | Authoritative index of 13 `prompt_id` values |
| `validation.py` | `REQUIRED_VARS`, `render_prompt`, `validate_prompt_args` |
| `base.py` | `PromptContext`, `compose_prompt` (stamps version in header) |
| `security_principles.py` | Evidence integrity, defensive security, Secured badge rules |
| `tool_names.py` | Canonical `security_coach_*` lists (must match MCP server) |
| `cli_commands.py` | CLI subcommand tree referenced in prompts |
| `contracts.py` | Section contracts (standard / assessment / verification / report) |
| `mcp_coach.py` | `server_instructions()` for FastMCP `instructions=` |
| `*_coach.py` | One builder per coaching workflow |

**Legacy shim:** `security_coach.prompts` re-exports `harden_finding`, `next_gap`, and `run_206_assessment` for older imports. New code should use `security_coach.promptlib`.

---

## Prompt inventory (registry IDs)

All IDs are registered in `PROMPT_REGISTRY` and exposed as MCP prompts (same names unless noted).

| `prompt_id` | Purpose | Required args (`validation`) | MCP notes |
|-------------|---------|------------------------------|-----------|
| `harden_finding` | Legacy alias: single-finding hardening | `finding_id`, `stack` | Same as slim finding workflow |
| `next_gap` | Legacy alias: next gap for a URL target | `target_url`, `stack` | |
| `run_206_assessment` | Kick off full 206 catalog assessment narrative | `target_url` | Points at assess tools; **not** 206 automated checks |
| `finding_coach` | Deep dive on one finding with evidence policy | (optional context) | Unknown IDs → explicit Unknown labels |
| `next_gap_coach` | Prioritized next fixes from fix queue / gaps | (optional) | |
| `remediation_coach` | Remediation + manual procedure path | (optional) | |
| `assessment_coach` | Assessment-wide coaching | (optional) | |
| `verification_coach` | Verify / regression / evidence comparison | (optional) | States match Phase 7 lifecycle |
| `risk_coach` | Risk, confidence, prioritization | (optional) | |
| `coverage_coach` | Coverage matrix / automation honesty | (optional) | |
| `report_coach` | Export-oriented reporting | (optional) | `report_style` default `technical` |
| `secured_journey` | Path toward Secured badge (no badge invention) | (optional) | |
| `cli_coach` | Map tasks to CLI when MCP unavailable | (optional) | |

Programmatic render:

```python
from security_coach.promptlib import render_prompt, list_prompt_ids, registry_manifest

print(registry_manifest())
print(render_prompt("finding_coach", assessment_id="...", finding_id="headers.csp", stack="node"))
```

---

## Evidence rules (prompt-side)

Every rendered prompt includes `shared_system_instructions()` from `security_principles.py`. Operators should align with engine policy in [`docs/security/evidence-policy.md`](../security/evidence-policy.md).

**Mandatory behaviors encoded in prompts**

- Never invent findings, evidence, checklist/WSTG IDs, or CVEs.
- Never claim **Pass**, **FIXED**, or **Secured** without tool-returned evidence.
- **MANUAL**, **BLOCKED**, **ERROR**, missing data → not Pass; missing context is labeled **Unknown — retrieve via tools**.
- Prefer canonical MCP tools `security_coach_*` (see `tool_names.ALL_CANONICAL`); legacy tool names may appear only as compatibility notes.
- Verification lifecycle strings in prompts must match `verification.lifecycle.ALL_STATES` (enforced in tests).
- Secured badge state only from status tools / CLI — never from prompt reasoning alone.

**Soft validation:** `assert_no_secret_keys()` in tests rejects prompts that look like they embed live secrets (`password=`, `BEGIN RSA PRIVATE KEY`, etc.).

---

## MCP integration

- **Server:** `src/security_coach/mcp/server.py`
- **Host instructions:** `FastMCP(..., instructions=server_instructions())` — includes prompt library version and canonical tool naming.
- **Prompts:** `@mcp.prompt()` functions delegate to `promptlib` builders (no duplicated prose in the server).
- **Tools:** Prompts reference the same `security_coach_*` tools registered as `@mcp.tool()` in the same file (Phases 4–7 lists exposed for tests via `list_phase*_tool_names()`).

Argument reference: [`docs/mcp/prompt-reference.md`](../mcp/prompt-reference.md).

---

## CLI integration

Prompts do not invoke the CLI directly; they document commands from `cli_commands.CLI_TREE` that must exist in `cli.py` (spot-checked in `tests/unit/test_promptlib.py`).

Typical operator flow:

```bash
security-coach assess-url https://your.example --by you
security-coach fix-queue <assessment-id>
security-coach explain <assessment-id> <check_id>
security-coach verify <assessment-id>
```

Use `cli_coach` when the host has no MCP tool access but can run shell commands.

---

## Versioning

| Artifact | Version field | Semantics |
|----------|---------------|-----------|
| Prompt library | `PROMPT_LIBRARY_VERSION` (`1.0.0`) | Bump when prompt text, registry IDs, or required vars change |
| Python package | `pyproject.toml` / MCP `VERSION` (`0.8.0`) | Product release; prompt lib can rev independently in header |
| Registry manifest | `registry_manifest()` | JSON-serializable list of IDs + library version |

**Compatibility:** MCP prompt **names** are stable for `harden_finding`, `next_gap`, and `run_206_assessment`. Expanded `*_coach` prompts are additive in 1.0.0.

---

## Testing

```bash
pytest tests/unit/test_promptlib.py -q
```

Coverage includes:

- Every registry ID renders without validation errors (sample kwargs)
- Required variables enforced for legacy slim prompts
- Optional coaches never fabricate Pass for unknown context
- Canonical tool list matches MCP phase tool name helpers
- Legacy `security_coach.prompts` shim parity
- `server_instructions()` and MCP import smoke

After doc or promptlib edits, refresh the repo inventory:

```bash
.venv/Scripts/python.exe docs/repository/generate_file_inventory.py
```

---

## Limitations (honesty)

- **206 catalog controls ≠ 206 automated live assessments.** `run_206_assessment` and `assessment_coach` guide authorized use of assess/verify tools; coverage remains **36 AUTOMATED / 153 MANUAL** (see `LIMITATIONS.md` and `security-coach coverage`).
- Prompts are **not** a second scoring engine; they must not override `AssessmentService` results.
- Verification coaching describes **on-demand** verify flows, not continuous production monitoring.
- Static/repo guidance is heuristic — not enterprise SAST depth.

For product bounds see [LIMITATIONS.md](../../LIMITATIONS.md). For control-level evidence rules see [evidence-policy.md](../security/evidence-policy.md).

---

## Related docs

- [PROMPT_INVENTORY.md](./PROMPT_INVENTORY.md) — migration / file discovery
- [prompt-reference.md](../mcp/prompt-reference.md) — MCP prompt names and parameters
- [src/security_coach/promptlib/README.md](../../src/security_coach/promptlib/README.md) — short developer README
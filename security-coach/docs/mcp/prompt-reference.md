# MCP prompt reference

Security Coach MCP server: `python -m security_coach.mcp.server` (FastMCP stdio).

**Prompt library version:** `1.0.0` (stamped in each rendered prompt header).

All prompts return a **single user-message string** for the host to inject into the model thread. They do not call tools themselves — they instruct the model which `security_coach_*` tools to use.

Host-level instructions (always on): `server_instructions()` — defensive scope, canonical tools, no invented Pass/Secured.

Parameter reference below matches `@mcp.prompt()` in `src/security_coach/mcp/server.py`.

---

## Legacy slim prompts

### `harden_finding`

| Parameter | Type | Required | Description |
|-----------|------|:--------:|-------------|
| `finding_id` | string | yes | Check / finding id (e.g. `headers.csp`) |
| `stack` | string | yes | Stack hint for remediation (e.g. `node+nginx`) |

**Description:** Legacy alias — Finding Coach with required `finding_id` + `stack`.

**Builder:** `promptlib.finding_coach.harden_finding`

---

### `next_gap`

| Parameter | Type | Required | Description |
|-----------|------|:--------:|-------------|
| `target_url` | string | yes | Authorized target URL |
| `stack` | string | yes | Stack hint |

**Description:** Legacy alias — Next Gap Coach for a URL target.

**Builder:** `promptlib.next_gap_coach.next_gap`

---

### `run_206_assessment`

| Parameter | Type | Required | Description |
|-----------|------|:--------:|-------------|
| `target_url` | string | yes | URL for dynamic assessment coaching |

**Description:** Coaching workflow to run authorized URL assessment across the **206-control catalog** (not a claim of 206 automated probes).

**Builder:** `promptlib.assessment_coach.build_run_206_assessment`

---

## Full coaches (optional context)

Empty strings are accepted; builders treat blanks as missing context (`Unknown — retrieve via tools`).

### `finding_coach`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Assessment UUID |
| `finding_id` | string | `""` | Finding / check id |
| `stack` | string | `""` | Stack hint |

Also passes `check_id=finding_id` internally.

---

### `next_gap_coach`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Existing assessment (if any) |
| `target_url` | string | `""` | Target URL |
| `stack` | string | `""` | Stack hint |

---

### `remediation_coach`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Assessment UUID |
| `finding_id` | string | `""` | Finding to remediate |
| `stack` | string | `""` | Stack hint |

---

### `assessment_coach`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Assessment UUID |
| `stack` | string | `""` | Stack hint |

---

### `verification_coach`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Assessment UUID |
| `finding_id` | string | `""` | Finding under verification |
| `verification_id` | string | `""` | Specific verification record |

---

### `risk_coach`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Assessment UUID |
| `finding_id` | string | `""` | Optional finding scope |

---

### `coverage_coach`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Optional assessment for scoped coverage narrative |

---

### `report_coach`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Assessment to report on |
| `report_style` | string | `"technical"` | `executive` \| `technical` \| `developer` \| `remediation` \| `risk` \| `verification` \| `coverage` (see `PromptContext.report_style`) |

---

### `secured_journey`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Assessment UUID |
| `stack` | string | `""` | Stack hint |

Does **not** award Secured — directs host to status tools only.

---

### `cli_coach`

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `assessment_id` | string | `""` | Optional assessment for command examples |

---

## Validation (programmatic)

```python
from security_coach.promptlib import validate_prompt_args, render_prompt

missing = validate_prompt_args("harden_finding", {"finding_id": "x"})  # -> ["stack"]
text = render_prompt("next_gap", target_url="http://127.0.0.1:8088/", stack="vue")
```

Only `harden_finding`, `next_gap`, and `run_206_assessment` have required keys in `validation.REQUIRED_VARS`. Coaches accept empty kwargs.

---

## Related

- [PROMPT_LIBRARY.md](../prompts/PROMPT_LIBRARY.md) — architecture and evidence rules
- [tool-reference.md](./tool-reference.md) — MCP tools prompts should call
- [client-config.md](./client-config.md) — stdio server setup
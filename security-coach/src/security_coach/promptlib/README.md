# Security Coach Prompt Library (`promptlib`)

Versioned, evidence-driven coaching prompts for CLI/MCP AI clients.

## Principles

- Live Security Coach tools/CLI are the source of truth.
- Never invent Pass, Secured, findings, evidence, or CVEs.
- Prefer canonical `security_coach_*` MCP tools (see `tool_names.py`).
- Verification states must match Phase 7 lifecycle strings.

## Prompt IDs

See `registry.list_prompt_ids()` — includes legacy `harden_finding` / `next_gap` plus coaches A–I and `cli_coach`.

## Usage

```python
from security_coach.promptlib import render_prompt, harden_finding

print(harden_finding("headers.csp", "node+nginx"))
print(render_prompt("verification_coach", assessment_id="...", finding_id="..."))
```

## Testing

```bash
pytest tests/unit/test_promptlib.py -q
```

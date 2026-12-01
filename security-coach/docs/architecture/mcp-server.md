# MCP server architecture (Phase 4)

```text
MCP Client (Cursor / Claude Desktop / …)
        │  stdio
        ▼
FastMCP protocol server  (security_coach.mcp.server)
        │
        ▼
AssessmentService        (security_coach.services.assessment)
        │
   ┌────┴────────────────────────────┐
   ▼                                 ▼
Dynamic engine                 Static engine
(runner / dynamic/*)           (static/*)
   │                                 │
   └────────────┬────────────────────┘
                ▼
        SQLite store + evidence + catalog + remediation
```

## SDK / transport

| Item | Choice |
|------|--------|
| SDK | `mcp` Python package — `mcp.server.fastmcp.FastMCP` |
| Transport | **stdio** (`mcp.run(transport="stdio")`) |
| Entry point | `security-coach-mcp` / `python -m security_coach.mcp.server` |
| Logging | stderr only (stdout reserved for MCP frames) |

The MCP layer is intentionally thin: no independent scoring.

## Canonical tools (21)

See `docs/mcp/tool-reference.md`. Legacy names (`assess_url`, …) remain as aliases.

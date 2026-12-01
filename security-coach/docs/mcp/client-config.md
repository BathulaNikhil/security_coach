# MCP client configuration

## Install

```bash
cd security-coach
uv sync
# or: pip install -e .
```

Entry points:

```bash
security-coach-mcp
python -m security_coach.mcp.server
```

## Cursor

`.cursor/mcp.json` (or Cursor Settings → MCP):

```json
{
  "mcpServers": {
    "security-coach": {
      "command": "D:/cybersecurity_practice/security-coach/.venv/Scripts/python.exe",
      "args": ["-m", "security_coach.mcp.server"],
      "cwd": "D:/cybersecurity_practice/security-coach"
    }
  }
}
```

On macOS/Linux use the venv `python` path and forward slashes.

## Claude Desktop (example)

```json
{
  "mcpServers": {
    "security-coach": {
      "command": "security-coach-mcp",
      "args": []
    }
  }
}
```

Ensure the CLI script is on `PATH` after install.

## Safety notes for clients

- Set `authorization_confirmed=true` only for targets you may test.
- API probes still need `allow_api_probes` or `api_base`.
- Do not ask the model to invent Pass results or exploit payloads.

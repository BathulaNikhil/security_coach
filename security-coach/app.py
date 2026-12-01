"""Vercel Python entrypoint — Security Coach MCP over Streamable HTTP.

Set Vercel project Root Directory to `security-coach`.
MCP URL after deploy: https://<project>.vercel.app/mcp

Local stdio MCP is unchanged (`security-coach-mcp` / `python -m security_coach.mcp.server`).
"""

from __future__ import annotations

import os

# Must be set before importing the FastMCP instance.
os.environ.setdefault("SECURITY_COACH_MCP_HTTP", "1")
# Ephemeral function filesystem — assessments do not persist across cold starts.
os.environ.setdefault("SECURITY_COACH_DB", "/tmp/security-coach.db")

from security_coach.mcp.server import mcp  # noqa: E402

app = mcp.streamable_http_app()

"""Repo-root Vercel entrypoint (monorepo). Prefer Root Directory = security-coach."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "security-coach" / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ.setdefault("SECURITY_COACH_MCP_HTTP", "1")
os.environ.setdefault("SECURITY_COACH_DB", "/tmp/security-coach.db")

from security_coach.mcp.server import mcp  # noqa: E402

app = mcp.streamable_http_app()

"""Standardized logging — stderr only for MCP/CLI safety (Phase 8)."""

from __future__ import annotations

import logging
import sys

from security_coach.core.evidence import redact_secrets


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        try:
            msg = super().format(record)
        except Exception:  # pragma: no cover
            msg = record.getMessage()
        return redact_secrets(msg)


def configure_logging(level: str = "INFO", *, name: str = "security_coach") -> logging.Logger:
    """
    Configure package logger once. Always attaches stderr handler.
    MCP stdio: never write application logs to stdout.
    """
    logger = logging.getLogger(name)
    if logger.handlers:
        logger.setLevel(getattr(logging, level.upper(), logging.INFO))
        return logger

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        RedactingFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    logger.addHandler(handler)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    return logger

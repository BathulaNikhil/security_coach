"""Shared application services — CLI and MCP call these (no duplicated engines)."""

from .assessment import AssessmentService

__all__ = ["AssessmentService"]

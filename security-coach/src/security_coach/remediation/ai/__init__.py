"""AI-assisted remediation adapters — external calls disabled by default."""

from .provider import NullProvider, TemplateProvider, get_provider

__all__ = ["NullProvider", "TemplateProvider", "get_provider"]

"""Provider-independent remediation assistants — network disabled by default."""

from __future__ import annotations

import os
from typing import Any, Protocol

from security_coach.remediation.ai.validate import validate_ai_proposal


class RemediationProvider(Protocol):
    name: str

    def propose(self, context: dict[str, Any]) -> dict[str, Any]:
        ...


class NullProvider:
    name = "null"

    def propose(self, context: dict[str, Any]) -> dict[str, Any]:
        return {
            "ok": False,
            "error": "ai_provider_disabled",
            "detail": "Set SECURITY_COACH_AI_ENABLED=1 and choose a provider; external share requires consent",
            "provider": self.name,
            "context_keys": sorted(context.keys()),
        }


class TemplateProvider:
    """Local template assistant — no network; still treated as untrusted proposal."""

    name = "local_template"

    def propose(self, context: dict[str, Any]) -> dict[str, Any]:
        summary = (
            f"Template-assisted remediation for {context.get('check_id')} "
            f"(family={context.get('family')}, confidence={context.get('confidence')})"
        )
        fw = context.get("framework_guidance") or []
        alt = [x.get("guidance") for x in fw if isinstance(x, dict) and x.get("guidance")]
        raw = {
            "summary": summary,
            "recommended_fix": context.get("secure_pattern")
            or "Apply catalog secure pattern; confirm ownership/encoding/parameterization in server code.",
            "alternative_fixes": alt[:3],
            "affected_files": [context["source_path"]] if context.get("source_path") else [],
            "limitations": (
                "Template provider does not call an LLM and does not prove a fix; "
                "source attribution and verification remain required."
            ),
            "developer_decisions": [
                "Confirm business authorization rules before changing access checks",
                "Choose framework-appropriate encoding/parameterization APIs",
            ],
            "security_claims": ["Proposal only — not a verified fix"],
            "provider": self.name,
        }
        validated = validate_ai_proposal(raw)
        if not validated.get("ok"):
            return validated
        return {"ok": True, "provider": self.name, "proposal": validated["proposal"]}


class ExternalHTTPProvider:
    """Stub external provider — refuses unless explicitly enabled + consented; no silent calls."""

    name = "external_http"

    def propose(self, context: dict[str, Any]) -> dict[str, Any]:
        if not context.get("allow_external_share"):
            return {
                "ok": False,
                "error": "external_share_consent_required",
                "provider": self.name,
            }
        if os.environ.get("SECURITY_COACH_AI_ENABLED", "").strip() not in {"1", "true", "yes"}:
            return {"ok": False, "error": "ai_not_enabled", "provider": self.name}
        endpoint = os.environ.get("SECURITY_COACH_AI_ENDPOINT", "").strip()
        if not endpoint:
            return {
                "ok": False,
                "error": "ai_endpoint_not_configured",
                "detail": "Set SECURITY_COACH_AI_ENDPOINT to enable external proposals",
                "provider": self.name,
            }
        # Intentionally do not perform network I/O in Phase 19 core — adapter is ready.
        return {
            "ok": False,
            "error": "external_provider_not_connected",
            "detail": "HTTP transport not activated in Phase 19; use local_template or deterministic modes",
            "provider": self.name,
            "endpoint_configured": True,
        }


def get_provider(name: str | None = None) -> RemediationProvider:
    choice = (name or os.environ.get("SECURITY_COACH_AI_PROVIDER") or "null").strip().lower()
    if choice in {"template", "local", "local_template"}:
        return TemplateProvider()
    if choice in {"external", "http", "external_http"}:
        return ExternalHTTPProvider()
    return NullProvider()

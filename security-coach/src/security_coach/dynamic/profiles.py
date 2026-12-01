"""Dynamic assessment profiles: quick / standard / comprehensive."""

from __future__ import annotations

from typing import Literal

DynamicProfile = Literal["quick", "standard", "comprehensive"]

DYNAMIC_PROFILES: tuple[str, ...] = ("quick", "standard", "comprehensive")

# Deterministic allow-lists. comprehensive = all registered probes (None filter).
_QUICK_IDS: frozenset[str] = frozenset(
    {
        "transport.https",
        "transport.hsts",
        "transport.tls_cert",
        "headers.csp",
        "headers.xfo",
        "headers.nosniff",
        "headers.referrer_policy",
        "headers.permissions_policy",
        "headers.cache_control",
        "cookies.flags",
        "recon.metafiles",
        "exposure.env",
        "exposure.server_header",
    }
)

_STANDARD_EXTRA: frozenset[str] = frozenset(
    {
        "headers.coop",
        "headers.corp",
        "headers.coep",
        "headers.cors_wildcard",
        "config.cors_preflight",
        "config.http_methods",
        "config.security_txt",
        "recon.fingerprint",
        "recon.sensitive_paths",
        "recon.well_known_openid",
        "exposure.noindex",
        "crypt.mixed_content_hint",
        "errh.stack_trace_leak",
        # API probes included in profile set; still BLOCKED unless gated on
        "api.https_only",
        "api.cors_credentialed",
        "api.auth_required",
        "api.rate_limit_hint",
        "api.content_type_enforce",
        "api.mass_assignment_safe",
    }
)

_STANDARD_IDS: frozenset[str] = _QUICK_IDS | _STANDARD_EXTRA


def probe_ids_for_profile(profile: str) -> list[str] | None:
    """
    Return sorted probe IDs for a profile, or None meaning "all probes".

    comprehensive → None (runner uses full registry order).
    """
    p = (profile or "standard").strip().lower()
    if p == "quick":
        return sorted(_QUICK_IDS)
    if p == "standard":
        return sorted(_STANDARD_IDS)
    if p == "comprehensive":
        return None
    raise ValueError(f"unknown dynamic profile: {profile}")


def profile_description(profile: str) -> str:
    p = (profile or "standard").strip().lower()
    return {
        "quick": "Minimal transport, headers, cookies, and limited exposure checks.",
        "standard": "Quick plus CORS, recon, configuration, and gated API probes.",
        "comprehensive": (
            "All dynamic probes including authenticated scenarios when configured. "
            "Not a penetration test."
        ),
    }.get(p, "")

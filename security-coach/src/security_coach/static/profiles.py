"""Static assessment profiles."""

from __future__ import annotations

from typing import Any, Literal

StaticProfile = Literal["quick", "standard", "comprehensive"]

STATIC_PROFILES = ("quick", "standard", "comprehensive")

PROFILE_LIMITATIONS: dict[str, dict[str, Any]] = {
    "quick": {
        "languages_fully_supported": [],
        "languages_partial": ["python", "javascript", "java"],
        "omits": [
            "Python/JS/Java injection heuristics (sql, command, xss, etc.)",
            "Taint-flow heuristics",
            "Most dependency advisory depth beyond manifests",
        ],
        "unsupported_patterns": [
            "ORM query builders without string SQL",
            "Framework-specific sinks (Django ORM, SQLAlchemy Core text() without AST match)",
            "Cross-file taint / interprocedural analysis",
        ],
        "absence_is_not_pass": True,
    },
    "standard": {
        "languages_fully_supported": [],
        "languages_partial": ["python", "javascript"],
        "omits": ["Java injection heuristics", "Deep taint flows (comprehensive-only)"],
        "unsupported_patterns": [
            "Cross-file dataflow",
            "Non-Python DB APIs without execute/executemany naming",
            "Templated SQL builders / Query DSL",
        ],
        "absence_is_not_pass": True,
    },
    "comprehensive": {
        "languages_fully_supported": [],
        "languages_partial": ["python", "javascript", "java"],
        "omits": ["Commercial SAST depth", "Compiled language binaries"],
        "unsupported_patterns": [
            "Full interprocedural/taint SAST",
            "Framework-aware sink catalogs beyond heuristics",
            "Languages other than scanned text extensions",
        ],
        "absence_is_not_pass": True,
    },
}


def profile_description(profile: str) -> str:
    return {
        "quick": "Secrets, committed env, dependency manifests, Dockerfile USER.",
        "standard": "Quick plus Python/JS injection heuristics and offline advisory matches.",
        "comprehensive": (
            "All static rules including Java heuristics and taint flows. "
            "Not a full commercial SAST substitute."
        ),
    }.get((profile or "").lower(), "")


def profile_limitations(profile: str) -> dict[str, Any]:
    """Honest profile limitation metadata for assessment meta / operators."""
    from .rules import list_rules, rule_ids_for_profile

    p = (profile or "standard").lower()
    base = dict(PROFILE_LIMITATIONS.get(p, PROFILE_LIMITATIONS["standard"]))
    selected = set(rule_ids_for_profile(p))
    all_ids = {r.rule_id for r in list_rules()}
    excluded = sorted(all_ids - selected)
    return {
        "profile": p,
        "description": profile_description(p),
        "rules_selected_count": len(selected),
        "rules_excluded_count": len(excluded),
        "rules_excluded_sample": excluded[:25],
        "note": (
            "Findings absent under this profile may exist under a broader profile — "
            "absence ≠ Pass for excluded rules or unsupported language/framework patterns."
        ),
        **base,
    }

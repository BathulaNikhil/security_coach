"""Static assessment profiles."""

from __future__ import annotations

from typing import Literal

StaticProfile = Literal["quick", "standard", "comprehensive"]

STATIC_PROFILES = ("quick", "standard", "comprehensive")


def profile_description(profile: str) -> str:
    return {
        "quick": "Secrets, committed env, dependency manifests, Dockerfile USER.",
        "standard": "Quick plus Python/JS injection heuristics and offline advisory matches.",
        "comprehensive": (
            "All static rules including Java heuristics and taint flows. "
            "Not a full commercial SAST substitute."
        ),
    }.get((profile or "").lower(), "")

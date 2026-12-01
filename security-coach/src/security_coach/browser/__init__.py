"""Phase 17 — scope-aware client-side / browser assessment helpers."""

from .availability import browser_backend_name, playwright_available
from .discovery import discover_client_surface
from .dom_analyze import analyze_scripts_for_sinks, html_context_for_marker
from .engine import BrowserAssessment, run_browser_passive_assessment
from .safety import validate_browser_navigation

__all__ = [
    "browser_backend_name",
    "playwright_available",
    "discover_client_surface",
    "analyze_scripts_for_sinks",
    "html_context_for_marker",
    "BrowserAssessment",
    "run_browser_passive_assessment",
    "validate_browser_navigation",
]

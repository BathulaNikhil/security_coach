"""Phase 16 — safe injection input discovery and scenario helpers."""

from .discovery import discover_inputs_from_inventory, discover_inputs_from_config
from .scenarios import HARMLESS_PAYLOADS, build_injection_scenarios, scenario_fingerprint

__all__ = [
    "discover_inputs_from_inventory",
    "discover_inputs_from_config",
    "HARMLESS_PAYLOADS",
    "build_injection_scenarios",
    "scenario_fingerprint",
]

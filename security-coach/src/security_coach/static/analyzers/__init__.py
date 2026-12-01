"""Static analyzers — read-only pattern checks (no code execution)."""

from .config_hygiene import analyze_config_hygiene
from .dataflow import analyze_taint_flows
from .dependency_manifest import analyze_dependency_manifests
from .dependency_sca import analyze_dependency_advisories
from .java_security import analyze_java_security
from .javascript_security import analyze_javascript_security
from .python_security import analyze_python_security
from .secrets import analyze_secrets

__all__ = [
    "analyze_secrets",
    "analyze_config_hygiene",
    "analyze_dependency_manifests",
    "analyze_dependency_advisories",
    "analyze_python_security",
    "analyze_javascript_security",
    "analyze_java_security",
    "analyze_taint_flows",
]

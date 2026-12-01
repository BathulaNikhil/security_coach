"""Central probe registry — deterministic metadata for every dynamic check."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from ..catalog import load_check_map
from ..checks.base import CheckSpec, all_checks
from ..models import ExecutionMode, Severity

# Category taxonomy (Phase 2)
PROBE_CATEGORIES = frozenset(
    {
        "transport",
        "tls",
        "headers",
        "cookies",
        "cors",
        "authentication",
        "authorization",
        "session",
        "api",
        "recon",
        "exposure",
        "browser",
        "configuration",
        "injection",
        "business_logic",
        "browser",
    }
)

_CATEGORY_BY_PREFIX: list[tuple[str, str]] = [
    ("transport.", "transport"),
    ("headers.cors", "cors"),
    ("headers.", "headers"),
    ("cookies.", "cookies"),
    ("sess.", "session"),
    ("auth.", "authentication"),
    ("authz.", "authorization"),
    ("api.", "api"),
    ("inj.", "injection"),
    ("busl.", "business_logic"),
    ("browser.", "browser"),
    ("recon.", "recon"),
    ("exposure.", "exposure"),
    ("crypt.", "browser"),
    ("errh.", "configuration"),
    ("config.cors", "cors"),
    ("config.http_methods", "configuration"),
    ("config.security_txt", "recon"),
]


def _infer_category(probe_id: str, explicit: str = "") -> str:
    if explicit and explicit.lower() in PROBE_CATEGORIES:
        return explicit.lower()
    # Map legacy CONF/etc. bucket names
    legacy = {
        "CONF": "configuration",
        "SESS": "session",
        "ATHN": "authentication",
        "ATHZ": "authorization",
        "INFO": "recon",
    }
    if explicit in legacy:
        return legacy[explicit]
    for prefix, cat in _CATEGORY_BY_PREFIX:
        if probe_id.startswith(prefix):
            return cat
    return "configuration"


def _permissions_for(probe_id: str, spec_perms: list[str]) -> list[str]:
    perms = list(spec_perms or [])
    if probe_id.startswith("api."):
        if "allow_api_probes" not in perms:
            perms.append("allow_api_probes")
    if probe_id.startswith(("auth.", "sess.", "authz.")) and probe_id not in {
        # unauthenticated surface checks
    }:
        if probe_id.startswith("authz.") or probe_id.startswith("auth.") or probe_id.startswith("sess."):
            if "allow_authenticated" not in perms and probe_id not in {
                # still gated at runtime via CheckContext
            }:
                # Most auth/session/authz checks are gated; declare it.
                if "allow_authenticated" not in perms:
                    perms.append("allow_authenticated")
    return sorted(set(perms))


@dataclass(frozen=True)
class ProbeDescriptor:
    probe_id: str
    name: str
    description: str
    category: str
    control_ids: list[str]
    mapping_confidence: str
    severity: str
    assessment_type: str  # automated | hybrid | manual
    required_permissions: list[str]
    safety_classification: str
    http_methods: list[str]
    request_limits: dict[str, Any]
    timeout_seconds: float
    evidence_schema: list[str]
    result_evaluation_policy: str
    remediation_refs: list[str]
    test_coverage: str
    checklist_ids: list[int] = field(default_factory=list)
    wstg_ids: list[str] = field(default_factory=list)
    pass_eligibility: str = "requires_manual_confirmation"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_CACHE: dict[str, ProbeDescriptor] | None = None


def _methods_guess(probe_id: str, safe_policy: str) -> list[str]:
    policy = (safe_policy or "").upper()
    methods: list[str] = []
    for m in ("GET", "HEAD", "OPTIONS", "TRACE", "POST"):
        if m in policy:
            methods.append(m)
    if not methods:
        if probe_id.startswith("api.") or "OPTIONS" in policy:
            methods = ["GET", "OPTIONS"]
        elif probe_id == "config.http_methods":
            methods = ["OPTIONS", "TRACE"]
        else:
            methods = ["GET", "HEAD"]
    return methods


def build_probe_registry(*, refresh: bool = False) -> dict[str, ProbeDescriptor]:
    """Build deterministic registry keyed by probe_id (sorted insertion)."""
    global _CACHE
    if _CACHE is not None and not refresh:
        return dict(_CACHE)

    check_map = load_check_map()
    cmap = check_map.get("checks") if isinstance(check_map, dict) else {}
    if not isinstance(cmap, dict):
        cmap = {}

    registry: dict[str, ProbeDescriptor] = {}
    for check in sorted(
        all_checks(),
        key=lambda c: getattr(getattr(c, "spec", None), "check_id", None)
        or getattr(c, "check_id", "")
        or "",
    ):
        spec: CheckSpec | None = getattr(check, "spec", None)
        probe_id = (spec.check_id if spec else None) or getattr(check, "check_id", None)
        if not probe_id:
            continue
        meta = cmap.get(probe_id) or {}
        title = (spec.title if spec else None) or getattr(check, "title", probe_id)
        checklist = list(meta.get("checklist_ids") or (spec.checklist_ids if spec else []) or [])
        wstg = list(meta.get("wstg_ids") or (spec.wstg_ids if spec else []) or [])
        controls = [f"checklist.{c}" for c in checklist] + [
            f"wstg.{str(w).upper()}" for w in wstg
        ]
        confidence = str(meta.get("confidence") or "PARTIAL").upper()
        severity = (
            (spec.default_severity.value if spec and isinstance(spec.default_severity, Severity) else None)
            or str(meta.get("severity") or "medium")
        )
        exec_mode = (
            spec.execution_mode.value
            if spec and isinstance(spec.execution_mode, ExecutionMode)
            else ExecutionMode.AUTOMATED.value
        )
        safe_policy = (spec.safe_policy if spec else "") or "GET/HEAD via probe_url/scoped_request"
        category = _infer_category(probe_id, (spec.category if spec else "") or "")
        perms = _permissions_for(probe_id, list(spec.permissions if spec else []) or [])
        desc = ProbeDescriptor(
            probe_id=probe_id,
            name=str(title),
            description=str(meta.get("description") or title),
            category=category,
            control_ids=controls,
            mapping_confidence=confidence,
            severity=str(severity),
            assessment_type=exec_mode,
            required_permissions=perms,
            safety_classification="safe_observation",
            http_methods=_methods_guess(probe_id, safe_policy),
            request_limits={"max_body_bytes": 4096, "max_redirects": 3},
            timeout_seconds=10.0,
            evidence_schema=list(
                (spec.expected_evidence if spec else None)
                or ["status", "security_headers", "detail"]
            ),
            result_evaluation_policy=str(
                meta.get("pass_eligibility") or "mapping_confidence_gate"
            ),
            remediation_refs=[probe_id],
            test_coverage="unit+mock" if confidence in {"DIRECT", "PARTIAL"} else "unit",
            checklist_ids=[int(x) for x in checklist],
            wstg_ids=[str(w).upper() for w in wstg],
            pass_eligibility=str(
                meta.get("pass_eligibility") or "requires_manual_confirmation"
            ),
        )
        registry[probe_id] = desc

    _CACHE = registry
    return dict(registry)


def list_probes(*, category: str | None = None) -> list[ProbeDescriptor]:
    reg = build_probe_registry()
    rows = list(reg.values())
    if category:
        rows = [r for r in rows if r.category == category]
    return sorted(rows, key=lambda r: r.probe_id)


def get_probe(probe_id: str) -> ProbeDescriptor | None:
    return build_probe_registry().get(probe_id)


def validate_registry_against_catalog() -> list[str]:
    """Return errors for invalid control references or unsupported false claims."""
    errors: list[str] = []
    from ..catalog import checklist_items, wstg_cases

    c_ids = {
        int(r.get("id"))
        for r in checklist_items()
        if isinstance(r, dict) and r.get("id") is not None
    }
    w_ids = {
        str(r.get("id")).upper()
        for r in wstg_cases()
        if isinstance(r, dict) and r.get("id")
    }
    for probe in list_probes():
        if probe.mapping_confidence == "UNSUPPORTED":
            # Must not claim automated pass coverage
            if probe.pass_eligibility in {"auto_pass", "direct_pass"}:
                errors.append(f"{probe.probe_id}: UNSUPPORTED cannot claim auto pass")
        for cid in probe.checklist_ids:
            if cid not in c_ids:
                errors.append(f"{probe.probe_id}: unknown checklist id {cid}")
        for wid in probe.wstg_ids:
            if wid not in w_ids:
                errors.append(f"{probe.probe_id}: unknown WSTG id {wid}")
    return errors

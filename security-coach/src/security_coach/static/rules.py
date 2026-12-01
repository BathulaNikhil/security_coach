"""Static rule registry — metadata for every implemented SAST rule."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Callable

RuleFn = Callable[..., list[Any]]


@dataclass(frozen=True)
class StaticRule:
    rule_id: str
    name: str
    description: str
    language: str  # python | javascript | typescript | java | multi | config | deps
    frameworks: tuple[str, ...] = ()
    category: str = "configuration"
    severity: str = "medium"
    confidence: str = "PARTIAL"  # finding confidence (not mapping confidence)
    cwe: str | None = None
    control_ids: tuple[str, ...] = ()
    mapping_confidence: str = "PARTIAL"
    evidence_required: tuple[str, ...] = ("path", "line", "snippet_redacted")
    remediation_id: str | None = None
    fixture_positive: str | None = None
    fixture_negative: str | None = None
    profiles: tuple[str, ...] = ("standard", "comprehensive")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_RULES: dict[str, StaticRule] = {}


def register_rule(rule: StaticRule) -> StaticRule:
    if rule.rule_id in _RULES:
        raise ValueError(f"duplicate static rule: {rule.rule_id}")
    _RULES[rule.rule_id] = rule
    return rule


def get_rule(rule_id: str) -> StaticRule | None:
    _ensure_builtin_rules()
    return _RULES.get(rule_id)


def list_rules(
    *,
    language: str | None = None,
    category: str | None = None,
    profile: str | None = None,
) -> list[StaticRule]:
    _ensure_builtin_rules()
    rows = list(_RULES.values())
    if language:
        rows = [r for r in rows if r.language in {language, "multi"} or language in r.language]
    if category:
        rows = [r for r in rows if r.category == category]
    if profile:
        rows = [r for r in rows if profile in r.profiles or profile == "comprehensive"]
        if profile == "comprehensive":
            rows = list(_RULES.values())
            if category:
                rows = [r for r in rows if r.category == category]
            if language:
                rows = [r for r in rows if r.language in {language, "multi"}]
    return sorted(rows, key=lambda r: r.rule_id)


def rule_ids_for_profile(profile: str) -> list[str]:
    p = (profile or "standard").lower()
    _ensure_builtin_rules()
    if p == "comprehensive":
        return sorted(_RULES.keys())
    return sorted(r.rule_id for r in _RULES.values() if p in r.profiles)


_LOADED = False


def _ensure_builtin_rules() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    # Secrets / config / deps (existing analyzers)
    register_rule(
        StaticRule(
            rule_id="static.secret.hardcoded",
            name="Hardcoded secrets",
            description="High-confidence secret patterns (AWS keys, PEM, api_key assignments).",
            language="multi",
            category="secrets",
            severity="high",
            confidence="HIGH",
            cwe="CWE-798",
            control_ids=("checklist.3", "checklist.13"),
            mapping_confidence="DIRECT",
            remediation_id="static.secret.hardcoded",
            profiles=("quick", "standard", "comprehensive"),
            fixture_positive="tests/fixtures/static_vuln/secrets_bad.py",
            fixture_negative="tests/fixtures/static_safe/secrets_ok.py",
        )
    )
    register_rule(
        StaticRule(
            rule_id="static.config.env_committed",
            name="Committed .env secrets",
            description="Committed env files containing secret-like KEY=value pairs.",
            language="config",
            category="configuration",
            severity="high",
            confidence="HIGH",
            cwe="CWE-200",
            control_ids=("checklist.2", "checklist.3"),
            mapping_confidence="DIRECT",
            profiles=("quick", "standard", "comprehensive"),
        )
    )
    register_rule(
        StaticRule(
            rule_id="static.deps.manifest_present",
            name="Dependency manifests",
            description="Discover package manifests for SCA follow-up.",
            language="deps",
            category="dependencies",
            severity="info",
            confidence="HIGH",
            mapping_confidence="INDIRECT",
            profiles=("quick", "standard", "comprehensive"),
        )
    )
    register_rule(
        StaticRule(
            rule_id="static.deps.advisory_match",
            name="Known dependency advisories",
            description="Match lock/manifest versions against offline advisory pack.",
            language="deps",
            category="dependencies",
            severity="high",
            confidence="MEDIUM",
            cwe="CWE-1395",
            mapping_confidence="PARTIAL",
            profiles=("standard", "comprehensive"),
        )
    )
    # Python
    for rid, name, cat, cwe, controls in (
        ("static.python.sql_injection", "Python SQL injection (string-built queries)", "injection", "CWE-89", ("checklist.17", "wstg.WSTG-INJT-04")),
        ("static.python.command_injection", "Python command injection", "injection", "CWE-78", ("checklist.52", "wstg.WSTG-INJT-11")),
        ("static.python.unsafe_deserialize", "Python unsafe deserialization", "deserialization", "CWE-502", ("checklist.53",)),
        ("static.python.path_traversal", "Python path traversal", "file_handling", "CWE-22", ("checklist.22",)),
        ("static.python.ssti", "Python server-side template injection", "injection", "CWE-1336", ("checklist.16", "wstg.WSTG-INJT-17")),
        ("static.python.weak_hash", "Python weak password hashing", "cryptography", "CWE-328", ("checklist.4",)),
        ("static.python.debug_true", "Django/Flask debug enabled", "configuration", "CWE-489", ("checklist.46",)),
        ("static.python.ssrf_urlopen", "Python SSRF-prone URL open", "ssrf", "CWE-918", ("wstg.WSTG-INJT-18",)),
    ):
        register_rule(
            StaticRule(
                rule_id=rid,
                name=name,
                description=name,
                language="python",
                frameworks=("django", "flask", "fastapi"),
                category=cat,
                severity="high" if cat == "injection" else "medium",
                confidence="MEDIUM",
                cwe=cwe,
                control_ids=controls,
                mapping_confidence="PARTIAL",
                profiles=("standard", "comprehensive") if cat != "secrets" else ("quick", "standard", "comprehensive"),
                fixture_positive=f"tests/fixtures/static_vuln/{rid.split('.')[-1]}.py",
                fixture_negative=f"tests/fixtures/static_safe/{rid.split('.')[-1]}.py",
            )
        )
    # JavaScript / TypeScript
    for rid, name, cat, cwe, controls in (
        ("static.js.sql_injection", "JS SQL string concatenation", "injection", "CWE-89", ("checklist.17", "wstg.WSTG-INJT-04")),
        ("static.js.command_injection", "JS child_process injection", "injection", "CWE-78", ("checklist.52", "wstg.WSTG-INJT-11")),
        ("static.js.xss_innerhtml", "Unsafe innerHTML / document.write", "injection", "CWE-79", ("checklist.19", "wstg.WSTG-CLNT-01")),
        ("static.js.eval", "Use of eval / new Function", "injection", "CWE-95", ("checklist.19",)),
        ("static.js.jwt_none", "JWT algorithm none / missing verify", "authentication", "CWE-347", ("checklist.5",)),
        ("static.js.path_traversal", "JS path traversal via user path", "file_handling", "CWE-22", ("checklist.22",)),
    ):
        register_rule(
            StaticRule(
                rule_id=rid,
                name=name,
                description=name,
                language="javascript",
                frameworks=("express", "react", "vue", "node"),
                category=cat,
                severity="high" if cat == "injection" else "medium",
                confidence="MEDIUM",
                cwe=cwe,
                control_ids=controls,
                mapping_confidence="PARTIAL",
                profiles=("standard", "comprehensive"),
            )
        )
    # Java / Spring (heuristic)
    for rid, name, cat, cwe in (
        ("static.java.sql_injection", "Java Statement string concat", "injection", "CWE-89"),
        ("static.java.unsafe_deserialize", "Java ObjectInputStream readObject", "deserialization", "CWE-502"),
        ("static.java.actuator_exposure", "Spring actuator exposure hint", "configuration", "CWE-200"),
        ("static.java.weak_crypto", "Java weak crypto algorithms", "cryptography", "CWE-327"),
    ):
        register_rule(
            StaticRule(
                rule_id=rid,
                name=name,
                description=name,
                language="java",
                frameworks=("spring",),
                category=cat,
                severity="high" if cat in {"injection", "deserialization"} else "medium",
                confidence="LOW",
                cwe=cwe,
                mapping_confidence="PARTIAL",
                profiles=("comprehensive",),
            )
        )
    # Data-flow meta rules
    register_rule(
        StaticRule(
            rule_id="static.taint.http_to_sink",
            name="Taint: HTTP input to dangerous sink",
            description="Heuristic SOURCE→SINK flows (SQL/shell/path/HTML/URL).",
            language="multi",
            category="injection",
            severity="high",
            confidence="LOW",
            cwe="CWE-20",
            mapping_confidence="INDIRECT",
            profiles=("comprehensive",),
        )
    )
    # Docker / nginx
    register_rule(
        StaticRule(
            rule_id="static.docker.root_user",
            name="Dockerfile runs as root",
            description="Missing USER directive after final stage.",
            language="config",
            category="container_security",
            severity="medium",
            confidence="MEDIUM",
            cwe="CWE-250",
            mapping_confidence="PARTIAL",
            profiles=("standard", "comprehensive"),
        )
    )

"""Conservative finding correlation — evidence-based only (Phase 6)."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from security_coach.models import Finding
from security_coach.risk.limits import MAX_CORRELATION_CANDIDATES, MAX_CORRELATIONS_OUT

REL_SAME_ROOT_CAUSE = "SAME_ROOT_CAUSE"
REL_SAME_ENDPOINT = "SAME_ENDPOINT"
REL_SAME_COMPONENT = "SAME_COMPONENT"
REL_SAME_FILE = "SAME_FILE"
REL_SAME_CONTROL = "SAME_CONTROL"
REL_SHARED_DEPENDENCY = "SHARED_DEPENDENCY"
REL_SUPPORTING_EVIDENCE = "SUPPORTING_EVIDENCE"
REL_POTENTIAL_CHAIN = "POTENTIAL_CHAIN"
REL_RELATED_INDEPENDENT = "RELATED_BUT_INDEPENDENT"


def _ev(f: Finding) -> dict[str, Any]:
    return f.evidence if isinstance(f.evidence, dict) else {}


def _file_path(f: Finding) -> str:
    ev = _ev(f)
    return str(
        ev.get("path")
        or ev.get("file_path")
        or ev.get("file")
        or f.affected
        or ""
    ).replace("\\", "/").strip()


def _endpoint(f: Finding) -> str:
    ev = _ev(f)
    return str(ev.get("url") or ev.get("endpoint") or ev.get("path_url") or "").rstrip("/")


def _component(f: Finding) -> str:
    ev = _ev(f)
    return str(ev.get("component") or ev.get("package") or ev.get("dependency") or "").lower()


def _dep_key(f: Finding) -> str:
    ev = _ev(f)
    name = ev.get("package") or ev.get("dependency") or ev.get("name")
    ver = ev.get("version") or ev.get("resolved_version")
    if name:
        return f"{name}@{ver}" if ver else str(name)
    return ""


def _fingerprint(f: Finding) -> str:
    return str(_ev(f).get("fingerprint") or "")


def _controls(f: Finding) -> set[str]:
    out = {f"checklist.{c}" for c in (f.checklist_ids or [])}
    out |= {f"wstg.{str(w).upper()}" for w in (f.wstg_ids or [])}
    return out


def _engine(f: Finding) -> str:
    return str(_ev(f).get("engine") or ("static" if f.check_id.startswith("static.") else "dynamic"))


def correlate_findings(findings: list[Finding]) -> dict[str, Any]:
    """
    Build conservative correlations. Never correlate on severity/category/description alone.
    """
    items = findings[:MAX_CORRELATION_CANDIDATES]
    relations: list[dict[str, Any]] = []

    def add(
        a: Finding,
        b: Finding,
        rel: str,
        *,
        confidence: str,
        explanation: str,
        evidence_refs: list[str],
        method: str,
    ) -> None:
        if len(relations) >= MAX_CORRELATIONS_OUT:
            return
        relations.append(
            {
                "correlation_id": str(uuid4()),
                "relationship_type": rel,
                "finding_ids": [a.check_id, b.check_id],
                "confidence": confidence,
                "evidence_references": evidence_refs,
                "explanation": explanation,
                "correlation_method": method,
                "established": "automatic",
                "engines": [_engine(a), _engine(b)],
            }
        )

    n = len(items)
    for i in range(n):
        for j in range(i + 1, n):
            if len(relations) >= MAX_CORRELATIONS_OUT:
                break
            a, b = items[i], items[j]

            # SAME_FILE — normalized path match, not merely same check category
            fa, fb = _file_path(a), _file_path(b)
            if fa and fb and fa == fb and a.check_id != b.check_id:
                add(
                    a,
                    b,
                    REL_SAME_FILE,
                    confidence="HIGH",
                    explanation=f"Both findings reference file '{fa}'",
                    evidence_refs=[fa],
                    method="normalized_file_path",
                )

            # SAME_ENDPOINT
            ea, eb = _endpoint(a), _endpoint(b)
            if ea and eb and ea == eb and a.check_id != b.check_id:
                add(
                    a,
                    b,
                    REL_SAME_ENDPOINT,
                    confidence="HIGH",
                    explanation=f"Both findings reference endpoint '{ea}'",
                    evidence_refs=[ea],
                    method="endpoint_reference",
                )

            # SHARED_DEPENDENCY
            da, db = _dep_key(a), _dep_key(b)
            if da and db and da == db:
                add(
                    a,
                    b,
                    REL_SHARED_DEPENDENCY,
                    confidence="HIGH",
                    explanation=f"Shared dependency key '{da}'",
                    evidence_refs=[da],
                    method="dependency_name_version",
                )

            # SAME_CONTROL — shared control id AND distinct check_ids
            shared = _controls(a) & _controls(b)
            if shared and a.check_id != b.check_id:
                # Prefer SUPPORTING if different engines
                rel = (
                    REL_SUPPORTING_EVIDENCE
                    if _engine(a) != _engine(b)
                    else REL_SAME_CONTROL
                )
                add(
                    a,
                    b,
                    rel,
                    confidence="MEDIUM",
                    explanation=f"Shared control ids: {sorted(shared)[:5]}",
                    evidence_refs=sorted(shared)[:8],
                    method="control_identifier_overlap",
                )

            # SAME_COMPONENT
            ca, cb = _component(a), _component(b)
            if ca and cb and ca == cb and not da:
                add(
                    a,
                    b,
                    REL_SAME_COMPONENT,
                    confidence="MEDIUM",
                    explanation=f"Same component '{ca}'",
                    evidence_refs=[ca],
                    method="component_identifier",
                )

            # SAME_ROOT_CAUSE — same fingerprint prefix family + same rule family
            fpa, fpb = _fingerprint(a), _fingerprint(b)
            if fpa and fpb and fpa == fpb:
                # Handled by duplicates — mark related independent if different engines
                add(
                    a,
                    b,
                    REL_SAME_ROOT_CAUSE,
                    confidence="HIGH",
                    explanation="Identical evidence fingerprint",
                    evidence_refs=[fpa],
                    method="stable_fingerprint",
                )

            # POTENTIAL_CHAIN — conservative: injection/sink heuristics only with evidence overlap
            chain = _potential_chain(a, b)
            if chain:
                add(
                    a,
                    b,
                    REL_POTENTIAL_CHAIN,
                    confidence="LOW",
                    explanation=chain,
                    evidence_refs=[x for x in (_file_path(a), _file_path(b), _endpoint(a), _endpoint(b)) if x][:4],
                    method="defensive_pattern_match",
                )

    return {
        "ok": True,
        "correlation_count": len(relations),
        "correlations": relations,
        "limits": {
            "max_candidates": MAX_CORRELATION_CANDIDATES,
            "max_out": MAX_CORRELATIONS_OUT,
            "processed": len(items),
            "truncated": len(findings) > len(items),
        },
        "note": (
            "Correlations require evidence overlap (path/endpoint/dependency/control/fingerprint). "
            "Severity or category match alone never correlates."
        ),
    }


def _potential_chain(a: Finding, b: Finding) -> str | None:
    """Very conservative chain hints — never confirmed exploit paths."""
    ids = {a.check_id.lower(), b.check_id.lower()}
    titles = f"{a.title} {b.title} {a.check_id} {b.check_id}".lower()

    # Same file + source-like + sink-like naming
    if _file_path(a) and _file_path(a) == _file_path(b):
        src = any(x in titles for x in ("input", "upload", "param", "request", "user"))
        sink = any(x in titles for x in ("exec", "command", "sql", "eval", "deserialize", "path_traversal"))
        if src and sink:
            return (
                "Same-file findings suggest a possible input→sink relationship; "
                "not confirmed without dataflow evidence"
            )

    # Exposure + authz style
    exposure = any("exposure" in x or "env" in x or "secret" in x for x in ids)
    authz = any("authz" in x or "auth." in x or "session" in x for x in ids)
    if exposure and authz and (_endpoint(a) or _endpoint(b)):
        return (
            "Exposure-related finding co-occurs with auth-related finding; "
            "potential chain only if same endpoint — verify manually"
        )
    return None

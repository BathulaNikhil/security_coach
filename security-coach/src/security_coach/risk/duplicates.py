"""Duplicate candidate detection — never auto-deletes findings (Phase 6)."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from security_coach.models import Finding
from security_coach.risk.limits import MAX_DUPLICATE_GROUPS, MAX_FINDINGS_PROCESSED


def _ev(f: Finding) -> dict[str, Any]:
    return f.evidence if isinstance(f.evidence, dict) else {}


def _fp(f: Finding) -> str:
    return str(_ev(f).get("fingerprint") or "")


def _locus(f: Finding) -> str:
    ev = _ev(f)
    path = str(ev.get("path") or ev.get("file_path") or "").replace("\\", "/")
    endpoint = str(ev.get("url") or ev.get("endpoint") or "")
    param = str(ev.get("parameter") or ev.get("param") or "")
    component = str(ev.get("component") or ev.get("package") or "")
    return "|".join([f.check_id, path, endpoint, param, component])


def _engine(f: Finding) -> str:
    return str(_ev(f).get("engine") or ("static" if f.check_id.startswith("static.") else "dynamic"))


def classify_pair(a: Finding, b: Finding) -> tuple[str, str, str]:
    """
    Returns (kind, confidence, explanation)
    kind: exact_duplicate | likely_duplicate | related_finding | independent_finding
    """
    # Prevent false merges across different loci
    path_a = str(_ev(a).get("path") or _ev(a).get("file_path") or "")
    path_b = str(_ev(b).get("path") or _ev(b).get("file_path") or "")
    ep_a = str(_ev(a).get("url") or _ev(a).get("endpoint") or "")
    ep_b = str(_ev(b).get("url") or _ev(b).get("endpoint") or "")
    param_a = str(_ev(a).get("parameter") or _ev(a).get("param") or "")
    param_b = str(_ev(b).get("parameter") or _ev(b).get("param") or "")
    comp_a = str(_ev(a).get("component") or _ev(a).get("package") or "")
    comp_b = str(_ev(b).get("component") or _ev(b).get("package") or "")

    if path_a and path_b and path_a != path_b:
        return ("independent_finding", "HIGH", "Different source locations")
    if ep_a and ep_b and ep_a != ep_b:
        return ("independent_finding", "HIGH", "Different endpoints")
    if param_a and param_b and param_a != param_b:
        return ("independent_finding", "HIGH", "Different vulnerable parameters")
    if comp_a and comp_b and comp_a != comp_b:
        return ("independent_finding", "HIGH", "Different affected components")

    fpa, fpb = _fp(a), _fp(b)
    if fpa and fpb and fpa == fpb:
        return ("exact_duplicate", "HIGH", "Identical evidence fingerprint")

    if a.check_id == b.check_id and _locus(a) == _locus(b):
        return ("exact_duplicate", "HIGH", "Identical check_id and locus")

    if a.check_id == b.check_id and (path_a == path_b or (not path_a and not path_b)):
        if _engine(a) != _engine(b):
            return (
                "likely_duplicate",
                "MEDIUM",
                "Same check_id across engines with compatible locus — cross-engine candidate",
            )
        return ("likely_duplicate", "MEDIUM", "Same check_id and compatible locus")

    if a.check_id.split(".")[0:2] == b.check_id.split(".")[0:2] and path_a and path_a == path_b:
        return ("related_finding", "LOW", "Same rule family and file — related, not duplicate")

    return ("independent_finding", "HIGH", "No evidence-backed duplicate signal")


def detect_duplicates(findings: list[Finding]) -> dict[str, Any]:
    items = findings[:MAX_FINDINGS_PROCESSED]
    # Union-find style groups for exact/likely only
    parent = list(range(len(items)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    pair_notes: list[dict[str, Any]] = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            kind, conf, expl = classify_pair(items[i], items[j])
            if kind in ("exact_duplicate", "likely_duplicate"):
                union(i, j)
                pair_notes.append(
                    {
                        "a": items[i].check_id,
                        "b": items[j].check_id,
                        "kind": kind,
                        "confidence": conf,
                        "explanation": expl,
                        "engines": [_engine(items[i]), _engine(items[j])],
                    }
                )
            elif kind == "related_finding":
                pair_notes.append(
                    {
                        "a": items[i].check_id,
                        "b": items[j].check_id,
                        "kind": kind,
                        "confidence": conf,
                        "explanation": expl,
                        "engines": [_engine(items[i]), _engine(items[j])],
                    }
                )

    clusters: dict[int, list[int]] = {}
    for i in range(len(items)):
        clusters.setdefault(find(i), []).append(i)

    groups: list[dict[str, Any]] = []
    for members in clusters.values():
        if len(members) < 2:
            continue
        if len(groups) >= MAX_DUPLICATE_GROUPS:
            break
        member_findings = [items[i] for i in members]
        # Canonical: prefer FAIL over others, then higher severity order, then static+dynamic both listed
        def rank(f: Finding) -> tuple:
            status_r = {"Fail": 0, "Error": 1, "Blocked": 2, "Manual": 3, "Pass": 4, "N/A": 5}
            sev_r = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            return (
                status_r.get(f.status.value, 9),
                sev_r.get(f.severity.value, 9),
                f.check_id,
            )

        canonical = sorted(member_findings, key=rank)[0]
        groups.append(
            {
                "group_id": str(uuid4()),
                "kind": "duplicate_group",
                "canonical_finding_id": canonical.check_id,
                "member_finding_ids": [f.check_id for f in member_findings],
                "members": [
                    {
                        "check_id": f.check_id,
                        "engine": _engine(f),
                        "status": f.status.value,
                        "severity": f.severity.value,
                        "fingerprint": _fp(f) or None,
                        "evidence_ref": _locus(f),
                    }
                    for f in member_findings
                ],
                "why_grouped": [
                    n
                    for n in pair_notes
                    if n["a"] in {f.check_id for f in member_findings}
                    and n["b"] in {f.check_id for f in member_findings}
                    and n["kind"] in ("exact_duplicate", "likely_duplicate")
                ],
                "preserved_originals": True,
                "note": "Original findings retained — group is presentation-only",
            }
        )

    return {
        "ok": True,
        "duplicate_group_count": len(groups),
        "groups": groups,
        "pair_notes_sample": pair_notes[:50],
        "limits": {
            "processed": len(items),
            "truncated": len(findings) > len(items),
            "max_groups": MAX_DUPLICATE_GROUPS,
        },
    }

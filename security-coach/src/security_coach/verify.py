"""Re-run failed automated checks for an existing assessment."""

from __future__ import annotations

from datetime import datetime, timezone

from .catalog_matrix import build_assessment_coverage
from .coverage import build_catalog_coverage
from .models import Assessment, Status
from .runner import run_assessment
from .store import get_assessment, save_assessment


def verify_assessment(
    assessment_id: str,
    *,
    authorized_by: str,
    allow_private: bool = False,
) -> Assessment:
    prior = get_assessment(assessment_id)
    if not prior:
        raise KeyError(f"assessment not found: {assessment_id}")
    failed_ids = [
        f.check_id
        for f in prior.findings
        if f.status == Status.FAIL and not str(f.check_id).startswith("manual.")
    ]
    if not failed_ids:
        return prior
    mode = (prior.meta or {}).get("mode") or "auto"
    fresh = run_assessment(
        prior.target_url,
        authorized_by=authorized_by,
        check_ids=failed_ids,
        allow_private=allow_private,
        mode="auto",
        include_manual_guides=False,
    )
    by_id = {f.check_id: f for f in prior.findings}
    for f in fresh.findings:
        if str(f.check_id).startswith("manual."):
            continue
        by_id[f.check_id] = f
    prior.findings = list(by_id.values())
    prior.compute_risk()
    prior.meta["last_verified_at"] = datetime.now(timezone.utc).isoformat()
    prior.meta["verified_by"] = authorized_by
    prior.meta["mode"] = mode
    prior.meta["catalog_coverage"] = build_catalog_coverage(prior.findings)
    prior.meta["coverage_matrix"] = build_assessment_coverage(prior.findings)
    cm = prior.meta["coverage_matrix"]
    prior.meta["layers"] = {
        "mvp_probes": sum(1 for f in prior.findings if not str(f.check_id).startswith("manual.")),
        "manual_guides": sum(1 for f in prior.findings if str(f.check_id).startswith("manual.")),
        "checklist_70": cm["checklist_70"]["summary"]["total"],
        "wstg_136": cm["wstg_136"]["summary"]["total"],
    }
    save_assessment(prior)
    return prior

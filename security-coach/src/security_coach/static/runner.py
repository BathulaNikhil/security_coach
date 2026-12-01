"""Static repo assessment — bounded filesystem read; never executes repo code."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from security_coach.catalog_matrix import manual_guide_findings
from security_coach.models import Assessment, Finding
from security_coach.secured import refresh_assessment_meta
from security_coach.stack import detect_stack

from .engine import run_static_analyzers
from .profiles import profile_description, profile_limitations

SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        "__pycache__",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".eggs",
        "eggs",
        ".idea",
        ".vscode",
    }
)

MAX_FILES = 2000
MAX_FILE_BYTES = 512 * 1024  # 512 KiB
TEXT_EXTENSIONS = frozenset(
    {
        "",
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".sh",
        ".bash",
        ".zsh",
        ".md",
        ".txt",
        ".xml",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".sql",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".cs",
        ".dockerfile",
        ".properties",
        ".gradle",
        ".tf",
        ".hcl",
        ".pem",
        ".key",
        ".crt",
        ".example",
        ".sample",
        ".template",
    }
)

AssessMode = Literal["auto", "full"]


def _resolve_repo_root(repo_path: str) -> Path:
    root = Path(repo_path).expanduser().resolve(strict=False)
    if not root.exists():
        raise FileNotFoundError(f"repo_path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"repo_path is not a directory: {root}")
    return root


def _is_under_root(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve(strict=False).relative_to(root)
        return True
    except ValueError:
        return False


def _should_skip_dir(name: str) -> bool:
    return name in SKIP_DIR_NAMES or name.endswith(".egg-info")


def _looks_text(path: Path) -> bool:
    name = path.name
    if name == "Dockerfile" or name.startswith("Dockerfile."):
        return True
    if name.startswith(".env"):
        return True
    suf = path.suffix.lower()
    return suf in TEXT_EXTENSIONS


def iter_scanned_files(
    root: Path,
    *,
    max_files: int = MAX_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Bounded walk: skip heavy/vendor dirs, cap file count and size.
    Returns (files, stats). Each file: {rel_path, abs_path, text, size}.
    Never executes files or installs dependencies.
    """
    files: list[dict[str, Any]] = []
    skipped_dirs = 0
    skipped_large = 0
    skipped_binaryish = 0
    errors = 0

    for dirpath, dirnames, filenames in os_walk_safe(root):
        # Prune in-place
        kept: list[str] = []
        for d in dirnames:
            if _should_skip_dir(d):
                skipped_dirs += 1
                continue
            child = Path(dirpath) / d
            if not _is_under_root(root, child):
                skipped_dirs += 1
                continue
            kept.append(d)
        dirnames[:] = kept

        for name in filenames:
            if len(files) >= max_files:
                break
            abs_path = Path(dirpath) / name
            if not _is_under_root(root, abs_path):
                continue
            try:
                # Skip symlinks to avoid escaping the repo root via link targets
                if abs_path.is_symlink() or not abs_path.is_file():
                    continue
                size = abs_path.stat().st_size
            except OSError:
                errors += 1
                continue
            if size > max_file_bytes:
                skipped_large += 1
                continue
            if not _looks_text(abs_path):
                skipped_binaryish += 1
                continue
            try:
                raw = abs_path.read_bytes()
            except OSError:
                errors += 1
                continue
            if b"\x00" in raw[:2048]:
                skipped_binaryish += 1
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                try:
                    text = raw.decode("utf-8", errors="replace")
                except Exception:
                    skipped_binaryish += 1
                    continue
            rel = abs_path.relative_to(root).as_posix()
            files.append(
                {
                    "rel_path": rel,
                    "abs_path": str(abs_path),
                    "text": text,
                    "size": size,
                }
            )
        if len(files) >= max_files:
            break

    stats = {
        "files_scanned": len(files),
        "max_files": max_files,
        "max_file_bytes": max_file_bytes,
        "skipped_dirs": skipped_dirs,
        "skipped_large": skipped_large,
        "skipped_non_text": skipped_binaryish,
        "read_errors": errors,
        "truncated": len(files) >= max_files,
    }
    return files, stats


def os_walk_safe(root: Path):
    """os.walk wrapper imported lazily to keep module surface clear."""
    import os

    return os.walk(root, topdown=True, followlinks=False)


def run_repo_assessment(
    repo_path: str,
    *,
    authorized_by: str = "operator",
    mode: str = "full",
    profile: str = "comprehensive",
    max_files: int = MAX_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> Assessment:
    """
    Static assessment of a local repository.

    - Does not execute repository code or install dependencies
    - Bounded walk with path-traversal-safe resolution under repo root
    - mode=full attaches guided MANUAL catalog findings (optional coverage layer)
    - profile: quick | standard | comprehensive (not a full commercial SAST)
    """
    root = _resolve_repo_root(repo_path)
    target_url = f"repo://{root.as_posix()}"
    assessment = Assessment.new(target_url=target_url, authorized_by=authorized_by)
    assessment.meta["kind"] = "repo"
    assessment.meta["repo_path"] = str(root)
    assessment.meta["mode"] = mode
    assessment.meta["profile"] = profile
    assessment.meta["profile_description"] = profile_description(profile)
    plim = profile_limitations(profile)
    assessment.meta["profile_limitations"] = plim
    assessment.meta["engine"] = "static"
    assessment.meta["static"] = {
        "executes_code": False,
        "installs_dependencies": False,
        "skip_dirs": sorted(SKIP_DIR_NAMES),
        "pipeline": "static_v3",
        "profile_limitations": plim,
    }

    files, stats = iter_scanned_files(
        root, max_files=max_files, max_file_bytes=max_file_bytes
    )
    assessment.meta["static"]["walk"] = stats

    findings, analyzer_meta = run_static_analyzers(files, profile=profile)
    assessment.meta["static"].update(analyzer_meta)
    assessment.findings.extend(findings)

    include_manual = str(mode).lower() == "full"
    if include_manual:
        assessment.findings.extend(manual_guide_findings(only_uncovered=True))

    assessment.stack = detect_stack(root)
    # Distinguish confirmed stack detection vs inferred
    if isinstance(assessment.stack, dict):
        assessment.stack.setdefault("detection_confidence", "inferred_from_manifests")
    assessment.compute_risk()
    refresh_assessment_meta(assessment)
    try:
        from security_coach.core.engine import (
            attach_lifecycle_meta,
            collect_evidence_from_findings,
            findings_to_canonical,
        )
        from security_coach.core.lifecycle import AssessmentPhase, AssessmentRecord

        record = AssessmentRecord.create(
            project_id="default",
            mode="repo",
            target_metadata={"repo_path": str(root), "profile": profile},
        )
        record.legacy_assessment_id = assessment.id
        record.phase = AssessmentPhase.COMPLETED
        if analyzer_meta.get("analyzers_errors"):
            record.phase = AssessmentPhase.PARTIALLY_COMPLETED
            assessment.meta["partial"] = True
        canonical = findings_to_canonical(assessment)
        evidence = collect_evidence_from_findings(
            record.id, assessment.findings, canonical
        )
        record.execution_summary = {
            "finding_count": len(canonical),
            "evidence_count": len(evidence),
            "profile": profile,
            "analyzer_errors": analyzer_meta.get("analyzers_errors") or [],
        }
        record.result_summary = {"secured": assessment.meta.get("secured")}
        attach_lifecycle_meta(record, assessment, canonical, evidence)
        refresh_assessment_meta(assessment)
    except Exception as exc:  # pragma: no cover
        assessment.meta["lifecycle_error"] = str(exc)[:200]
    return assessment


def run_repo_assessment_safe(
    repo_path: str,
    *,
    authorized_by: str = "operator",
    mode: str = "full",
    profile: str = "comprehensive",
) -> dict[str, Any]:
    try:
        a = run_repo_assessment(
            repo_path, authorized_by=authorized_by, mode=mode, profile=profile
        )
        return {"ok": True, "assessment": a.to_dict(), "assessment_id": a.id}
    except FileNotFoundError as exc:
        return {"ok": False, "error": "repo_not_found", "detail": str(exc)}
    except NotADirectoryError as exc:
        return {"ok": False, "error": "repo_not_directory", "detail": str(exc)}
    except OSError as exc:
        return {"ok": False, "error": "repo_io_error", "detail": str(exc)}
    except ValueError as exc:
        return {"ok": False, "error": "invalid_repo", "detail": str(exc)}


def _finding_dedupe_key(finding: Finding) -> str:
    ev = finding.evidence or {}
    fp = ev.get("fingerprint") if isinstance(ev, dict) else None
    if fp:
        return f"fp:{fp}"
    return f"id:{finding.check_id}|{finding.status.value}|{(finding.affected or '')[:120]}"


def _merge_project_findings(
    static_findings: list[Finding],
    dynamic_findings: list[Finding],
) -> tuple[list[Finding], dict[str, Any]]:
    """Merge engines without overwriting provenance; dedupe equivalents."""
    merged: list[Finding] = []
    seen: dict[str, Finding] = {}
    deduped = 0
    for engine, group in (("static", static_findings), ("dynamic", dynamic_findings)):
        for f in group:
            f.evidence = {
                **(f.evidence or {}),
                "engine": engine,
                "engine_provenance": [engine],
            }
            key = _finding_dedupe_key(f)
            if key in seen:
                prior = seen[key]
                prov = list((prior.evidence or {}).get("engine_provenance") or [])
                if engine not in prov:
                    prov.append(engine)
                prior.evidence = {
                    **(prior.evidence or {}),
                    "engine_provenance": prov,
                    "deduplicated": True,
                    # Keep first engine's evidence body; record sibling reference
                    "sibling_engines": prov,
                }
                deduped += 1
                continue
            seen[key] = f
            merged.append(f)
    return merged, {"deduplicated_count": deduped, "kept": len(merged)}


def run_project_assessment(
    *,
    repo_path: str | None = None,
    target_url: str | None = None,
    authorized_by: str = "operator",
    mode: str = "full",
    profile: str = "comprehensive",
    allow_private: bool = True,
    allow_authenticated: bool = False,
    credentials: dict[str, Any] | None = None,
    auth_config: dict[str, Any] | None = None,
    roles: dict[str, Any] | None = None,
    api_base: str | None = None,
) -> Assessment:
    """Orchestrate static + dynamic engines; preserve independent results."""
    from security_coach.runner import run_assessment

    if not repo_path and not target_url:
        raise ValueError("assess-project requires --repo and/or --url")

    static_findings: list[Finding] = []
    dynamic_findings: list[Finding] = []
    stack: dict[str, Any] = {}
    engine_runs: list[dict[str, Any]] = []
    meta: dict[str, Any] = {
        "kind": "project",
        "mode": mode,
        "profile": profile,
        "engines": [],
        "engines_skipped": [],
        "engine_results": {},
    }
    display = target_url or f"repo://{Path(repo_path).resolve().as_posix()}"

    if repo_path:
        try:
            static_a = run_repo_assessment(
                repo_path,
                authorized_by=authorized_by,
                mode="auto",
                profile=profile,
            )
            static_findings = list(static_a.findings)
            stack = static_a.stack or {}
            meta["engines"].append("static")
            meta["repo_path"] = (static_a.meta or {}).get("repo_path")
            meta["static"] = (static_a.meta or {}).get("static")
            meta["engine_results"]["static"] = {
                "assessment_id": static_a.id,
                "finding_count": len(static_a.findings),
                "summary": static_a.to_dict().get("summary"),
                "secured": (static_a.meta or {}).get("secured"),
                "profile": profile,
            }
            engine_runs.append({"engine": "static", "status": "ok"})
        except Exception as exc:  # noqa: BLE001 — surface as blocked engine, keep other side
            meta["engines_skipped"].append(
                {"engine": "static", "reason": "error", "detail": str(exc)[:240]}
            )
            engine_runs.append({"engine": "static", "status": "error", "detail": str(exc)[:240]})
    else:
        meta["engines_skipped"].append({"engine": "static", "reason": "not_requested"})

    if target_url:
        try:
            dyn = run_assessment(
                target_url,
                authorized_by=authorized_by,
                repo_path=repo_path,
                allow_private=allow_private,
                mode="auto",
                profile=profile,
                include_manual_guides=False,
                allow_authenticated=allow_authenticated,
                credentials=credentials,
                auth_config=auth_config,
                roles=roles,
                api_base=api_base,
            )
            dynamic_findings = list(dyn.findings)
            meta["engines"].append("dynamic")
            if dyn.stack:
                stack = {**(stack or {}), **(dyn.stack or {})}
            display = target_url
            meta["engine_results"]["dynamic"] = {
                "assessment_id": dyn.id,
                "finding_count": len(dyn.findings),
                "summary": dyn.to_dict().get("summary"),
                "secured": (dyn.meta or {}).get("secured"),
                "profile": profile,
            }
            engine_runs.append({"engine": "dynamic", "status": "ok"})
        except Exception as exc:  # noqa: BLE001
            meta["engines_skipped"].append(
                {"engine": "dynamic", "reason": "error", "detail": str(exc)[:240]}
            )
            engine_runs.append({"engine": "dynamic", "status": "error", "detail": str(exc)[:240]})
    else:
        meta["engines_skipped"].append({"engine": "dynamic", "reason": "not_requested"})

    findings, merge_meta = _merge_project_findings(static_findings, dynamic_findings)
    meta["merge"] = merge_meta
    meta["engine_runs"] = engine_runs
    meta["correlation_note"] = (
        "Findings are associated on shared fingerprints/check ids only when evidence supports "
        "dedupe; engines never overwrite each other's evidence bodies."
    )

    assessment = Assessment.new(target_url=display, authorized_by=authorized_by)
    assessment.findings = findings
    if str(mode).lower() == "full":
        assessment.findings.extend(manual_guide_findings(only_uncovered=True))
    assessment.stack = stack
    assessment.meta.update(meta)
    assessment.compute_risk()
    refresh_assessment_meta(assessment)
    return assessment

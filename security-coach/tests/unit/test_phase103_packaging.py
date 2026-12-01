"""Phase 10.3 — packaging boundary: wheel excludes tests; sdist keeps OSS sources."""

from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _ensure_build(tmp_path: Path) -> tuple[Path, Path]:
    """Build into tmp_path/dist using the repo tree (does not publish)."""
    import subprocess
    import sys

    dist = tmp_path / "dist"
    dist.mkdir()
    subprocess.run(
        [sys.executable, "-m", "build", "--outdir", str(dist)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    wheels = list(dist.glob("*.whl"))
    sdists = list(dist.glob("*.tar.gz"))
    assert wheels, "wheel not produced"
    assert sdists, "sdist not produced"
    return wheels[0], sdists[0]


@pytest.fixture(scope="module")
def built_artifacts(tmp_path_factory):
    pytest.importorskip("build")
    tmp = tmp_path_factory.mktemp("p103_build")
    return _ensure_build(tmp)


def test_wheel_excludes_tests_and_includes_catalogs(built_artifacts):
    wheel, _ = built_artifacts
    with zipfile.ZipFile(wheel) as zf:
        names = [n.replace("\\", "/") for n in zf.namelist()]
    assert any("data/checklist-70.json" in n for n in names)
    assert any("data/advisories-offline.json" in n for n in names)
    assert any("data/wstg-136.json" in n for n in names)
    leaked = [
        n
        for n in names
        if n.startswith("tests/")
        or "/tests/" in n
        or "/fixtures/" in n
        or "annaccounting" in n.lower()
        or n.startswith("var/")
    ]
    assert leaked == []


def test_sdist_includes_tests_and_docs(built_artifacts):
    _, sdist = built_artifacts
    with tarfile.open(sdist, "r:gz") as tf:
        names = [m.name.replace("\\", "/") for m in tf.getmembers()]
    # setuptools prefixes with package-version/
    assert any("/tests/" in n and n.endswith(".py") for n in names)
    assert any("/docs/" in n and n.endswith(".md") for n in names)
    assert any(n.endswith("LICENSE") or n.endswith("/LICENSE") for n in names)
    assert any(n.endswith("CHANGELOG.md") or n.endswith("/CHANGELOG.md") for n in names)
    assert any(n.endswith("SECURITY.md") or n.endswith("/SECURITY.md") for n in names)
    assert not any("annaccounting" in n.lower() for n in names)


def test_sdist_rebuilds_installable_wheel(built_artifacts, tmp_path):
    import subprocess
    import sys
    import tarfile

    _, sdist = built_artifacts
    work = tmp_path / "sdist_extract"
    work.mkdir()
    with tarfile.open(sdist, "r:gz") as tf:
        tf.extractall(work)
    roots = [p for p in work.iterdir() if p.is_dir()]
    assert roots
    out = tmp_path / "rebuilt"
    out.mkdir()
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(out)],
        cwd=roots[0],
        check=True,
        capture_output=True,
        text=True,
    )
    rebuilt = list(out.glob("*.whl"))
    assert rebuilt
    with zipfile.ZipFile(rebuilt[0]) as zf:
        names = [n.replace("\\", "/") for n in zf.namelist()]
    assert any("data/checklist-70.json" in n for n in names)
    assert not any("/tests/" in n or n.startswith("tests/") for n in names)


def test_no_target_specific_assessment_artifacts_in_sources():
    # Avoid matching this test's own needle strings — search for assessment IDs + host only.
    needles = ("annaccounting.com", "9c77fa11-0433-4fcb-a7cc-5a57e95018fc", "2b6c4061-5e11-4ffc-94b2-f87b1db1dc3f")
    skip_names = {"test_phase103_packaging.py", "PHASE10.3_PRODUCTION_CLEANUP_AUDIT.md"}
    roots = [ROOT / "src", ROOT / "tests", ROOT / "docs", ROOT / "examples"]
    hits: list[str] = []
    for root in roots:
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.name in skip_names:
                continue
            if path.suffix.lower() not in {".py", ".md", ".json", ".yml", ".yaml", ".toml", ".txt"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore").lower()
            except OSError:
                continue
            for needle in needles:
                if needle.lower() in text:
                    hits.append(f"{path.relative_to(ROOT)}:{needle}")
    assert hits == []

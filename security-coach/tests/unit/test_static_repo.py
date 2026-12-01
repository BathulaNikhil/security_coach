from pathlib import Path

from security_coach.static import run_repo_assessment

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "vuln_repo"


def test_static_detects_secrets_and_env():
    a = run_repo_assessment(str(FIXTURE), mode="auto")
    ids = {f.check_id for f in a.findings}
    assert any("secret" in i for i in ids)
    assert any("env" in i for i in ids)
    assert (a.meta or {}).get("kind") == "repo"
    assert (a.meta or {}).get("secured", {}).get("total_206") == 206

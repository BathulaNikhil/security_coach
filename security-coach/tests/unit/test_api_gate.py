from security_coach.checks.api import ApiHttpsOnlyCheck
from security_coach.checks.base import CheckContext


def test_api_probes_blocked_by_default():
    ctx = CheckContext("http://127.0.0.1:9/")
    f = ApiHttpsOnlyCheck().run(ctx)
    assert f.status.value == "Blocked"
    assert f.evidence.get("gate") == "allow_api_probes"


def test_api_probes_enabled_with_flag():
    ctx = CheckContext("http://127.0.0.1:9/", allow_api_probes=True)
    f = ApiHttpsOnlyCheck().run(ctx)
    assert f.status.value != "Blocked" or f.evidence.get("gate") != "allow_api_probes"

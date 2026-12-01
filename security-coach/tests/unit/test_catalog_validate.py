from security_coach.catalog_validate import validate_catalogs


def test_catalog_206_valid():
    r = validate_catalogs()
    assert r["checklist_70"] == 70
    assert r["wstg_136"] == 136
    assert r["total_206"] == 206
    assert r["probes"] == 40
    assert r["ok"] is True
    assert r["errors"] == []

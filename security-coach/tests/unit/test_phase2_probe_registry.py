"""Phase 2 — probe registry shape and catalog validation."""

from security_coach.dynamic.registry import (
    PROBE_CATEGORIES,
    build_probe_registry,
    list_probes,
    validate_registry_against_catalog,
)


def test_build_probe_registry_has_40_probes():
    reg = build_probe_registry(refresh=True)
    assert len(reg) == 40
    assert len(reg) == len(build_probe_registry())


def test_validate_registry_against_catalog_clean():
    assert validate_registry_against_catalog() == []


def test_probe_categories_are_known_set():
    reg = build_probe_registry()
    cats = {desc.category for desc in reg.values()}
    assert cats
    assert cats <= PROBE_CATEGORIES


def test_list_probes_deterministic():
    a = [p.probe_id for p in list_probes()]
    b = [p.probe_id for p in list_probes()]
    assert a == b
    assert a == sorted(a)
    assert len(a) == 40

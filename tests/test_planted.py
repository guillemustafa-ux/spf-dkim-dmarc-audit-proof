"""Planted-error matrix (m) and controls (k).

Each planted case must produce exactly its expected finding IDs; each control
must produce none. (m0) pins the total, so dropping a case is also a failure.
"""
import pytest

from mailaudit.audit import audit
from mailaudit.resolver import FakeResolver
from planted import CONTROLS, PLANTED

PLANTED_TOTAL = 34


def found_ids(case):
    run = audit(case.domain, FakeResolver(case.zone()), list(case.selectors), "2026-11-30")
    return {f.id for f in run.findings}


@pytest.mark.parametrize("case", PLANTED, ids=lambda c: c.name)
def test_m_planted(case):
    assert found_ids(case) == case.expect


@pytest.mark.parametrize("case", CONTROLS, ids=lambda c: c.name)
def test_k_control(case):
    assert found_ids(case) == set()


def test_m0_every_planted_error_is_detected():
    detected = sum(1 for c in PLANTED if c.expect and c.expect <= found_ids(c))
    assert len(PLANTED) == PLANTED_TOTAL
    assert detected == 34, f"{detected} of {PLANTED_TOTAL} planted errors detected"

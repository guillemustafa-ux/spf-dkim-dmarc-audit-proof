"""Report, before/after comparison and staged plan (t1..t6)."""
from mailaudit.audit import audit
from mailaudit.compare import compare, render_compare
from mailaudit.plan import build_plan, render_plan
from mailaudit.report import render_report
from mailaudit.resolver import FakeResolver
from planted import KEY_2048, SHARED, rsa_key_b64

D = "acme-shop.example"


def before_zone():
    return {**SHARED,
            D: {"TXT": ["v=spf1 include:_spf.esp.example include:retired-esp.example ?all"]},
            f"_dmarc.{D}": {"TXT": ["v=DMARC1; p=none"]},
            f"s1._domainkey.{D}": {"TXT": [f"v=DKIM1; k=rsa; p={rsa_key_b64(1024)}"]}}


def after_zone():
    return {**SHARED,
            D: {"TXT": ["v=spf1 include:_spf.esp.example -all"]},
            f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@{D}"]},
            f"s1._domainkey.{D}": {"TXT": [f"v=DKIM1; k=rsa; p={KEY_2048}"]}}


def run(z, date):
    return audit(D, FakeResolver(z), ["s1"], date)


def test_t1_report_ranks_by_severity_and_gives_a_fix_for_each():
    md = render_report(run(before_zone(), "2026-11-01"))
    order = [md.index(f"[{s}]") for s in ("critical", "high", "medium")]
    assert order == sorted(order)
    assert md.count("**Fix:**") == md.count("**Evidence:**") == 7
    assert "<!-- audit-stats domain=acme-shop.example findings=7 critical=1 high=1 " in md


def test_t2_report_states_the_scope_of_authentication():
    md = render_report(run(after_zone(), "2026-11-30"))
    assert "does not measure or promise inbox placement" in md


def test_t3_compare_counts_closed_open_and_new():
    c = compare(run(before_zone(), "2026-11-01"), run(after_zone(), "2026-11-30"))
    assert len(c.closed) == 5 and len(c.still_open) == 2 and len(c.new) == 2
    md = render_compare(c)
    assert "<!-- compare-stats domain=acme-shop.example before=7 closed=5 open=2 new=2 -->" in md
    assert "**5 of 7 findings closed**" in md


def test_t4_compare_refuses_two_different_domains():
    a = run(before_zone(), "2026-11-01")
    b = run(after_zone(), "2026-11-30")
    b.domain = "other.example"
    try:
        compare(a, b)
    except ValueError as exc:
        assert "different domains" in str(exc)
    else:
        raise AssertionError("compare accepted two domains")


def test_t5_plan_starts_at_the_current_stage():
    p = build_plan(run(after_zone(), "2026-11-30"))
    assert [s.status for s in p.stages] == ["done", "done", "current", "next", "next"]
    assert "p=reject" in render_plan(p)


class _Row:
    def __init__(self, ip, frm, failing, total):
        self.source_ip, self.header_from, self.failing, self.total = ip, frm, failing, total


class _Summary:
    messages = 1200
    failing = [_Row("203.0.113.7", D, 40, 40)]


def test_t6_plan_holds_when_reports_show_failing_sources():
    p = build_plan(run(after_zone(), "2026-11-30"), _Summary())
    md = render_plan(p)
    assert p.hold
    assert "Hold" in md and "203.0.113.7" in md and "40 of 1200" in md

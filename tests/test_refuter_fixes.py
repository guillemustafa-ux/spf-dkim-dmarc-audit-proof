"""Cases from the independent refutation of 2026-11-30, tags (x1)..(x12) and (a1)..(a5).

Each test reproduces one reported defect; it failed before the fix.
"""
import re
from pathlib import Path

from mailaudit.audit import audit
from mailaudit.compare import compare
from mailaudit.dkim import check_selector
from mailaudit.dmarc import check_dmarc
from mailaudit.headers import analyze
from mailaudit.mtasts import check_mtasts
from mailaudit.plan import build_plan, render_plan
from mailaudit.resolver import FakeResolver
from mailaudit.spf import check_spf
from planted import KEY_2048, SHARED, baseline, rsa_key_b64

ROOT = Path(__file__).resolve().parents[1]
D = "acme.example"


def spf_ids(record, extra=None):
    z = {**SHARED, D: {"TXT": [record]}, **(extra or {})}
    r = check_spf(D, FakeResolver(z))
    return r, {f.id for f in r.findings}


def test_x1_terms_after_all_are_ignored():
    r, ids = spf_ids("v=spf1 ip4:192.0.2.1 -all include:dead.example")
    assert r.lookups == 0 and ids == {"SPF-AFTER-ALL"}
    ten = " ".join(f"include:inc{i}.esp.example" for i in range(10))
    r, ids = spf_ids(f"v=spf1 {ten} -all include:inc10.esp.example")
    assert r.lookups == 10 and "SPF-LOOKUP-LIMIT" not in ids
    _, ids = spf_ids("v=spf1 +all -all")
    assert "SPF-PASS-ALL" in ids


def run_with_dmarc(rec):
    z = {**SHARED, **baseline(D), f"_dmarc.{D}": {"TXT": [rec]}}
    return audit(D, FakeResolver(z), ["s1"], "2026-11-30")


def test_x2_plan_never_steps_back_to_a_weaker_policy():
    for rec, current in (("v=DMARC1; p=reject", 4), ("v=DMARC1; p=quarantine", 3)):
        p = build_plan(run_with_dmarc(rec))
        assert [s.status for s in p.stages].index("current") == current
        assert "Add rua=" in render_plan(p)


def test_x3_dns_errors_are_not_reported_as_missing_records():
    z = {**SHARED, **baseline(D)}
    for name, expected, check in (
        (f"_dmarc.{D}", "DMARC-DNS-ERROR", lambda r: check_dmarc(D, r).findings),
        (f"s1._domainkey.{D}", "DKIM-DNS-ERROR", lambda r: check_selector(D, "s1", r).findings),
        (f"_mta-sts.{D}", "MTASTS-DNS-ERROR", lambda r: check_mtasts(D, r)),
    ):
        ids = {f.id for f in check(FakeResolver(z, failing=frozenset({name})))}
        assert expected in ids and not ids & {"DMARC-MISSING", "DKIM-MISSING", "MTASTS-MISSING"}
    z[f"_dmarc.{D}"] = {"TXT": ["v=DMARC1; p=reject; rua=mailto:agg@vendor.example"]}
    r = FakeResolver(z, failing=frozenset({f"{D}._report._dmarc.vendor.example"}))
    ids = {f.id for f in check_dmarc(D, r).findings}
    assert "DMARC-DNS-ERROR" in ids and "DMARC-EXT-UNAUTH" not in ids


FORGED_RSPF = (
    "Authentication-Results: mx.receiver.example; dkim=none\n"
    "Received-SPF: pass (forged) client-ip=203.0.113.9; envelope-from=ceo@acme.example\n"
    "From: CEO <ceo@acme.example>\n"
    "Subject: x\n\nbody\n"
)


def test_x4_received_spf_is_not_used_when_an_authserv_id_is_given():
    v = analyze(FORGED_RSPF, authserv_id="mx.receiver.example")
    assert v.dmarc == "fail"
    v = analyze(FORGED_RSPF)
    assert any("can be forged" in n for n in v.notes)


def test_x5_compare_arithmetic_holds_with_a_repeated_destination():
    before = run_with_dmarc("v=DMARC1; p=reject; rua=mailto:x@vendor.example; ruf=mailto:x@vendor.example")
    keys = [f.key for f in before.findings]
    assert len(keys) == len(set(keys))
    c = compare(before, run_with_dmarc(f"v=DMARC1; p=reject; rua=mailto:dmarc@{D}"))
    assert len(c.closed) + len(c.still_open) == len(before.findings)


def test_x6_redirect_macro_and_missing_redirect_target():
    _, ids = spf_ids("v=spf1 redirect=%{d}._spf.vendor.example")
    assert ids == {"SPF-MACRO"}
    r, ids = spf_ids("v=spf1 ip4:192.0.2.1 redirect=gone.example")
    assert ids == {"SPF-TARGET-NONE"}
    assert "redirect=gone.example" in r.findings[0].evidence


def test_x7_two_key_records_at_one_selector_are_reported():
    z = {f"s1._domainkey.{D}": {"TXT": [f"v=DKIM1; p={KEY_2048}", f"v=DKIM1; p={rsa_key_b64(512)}"]}}
    assert {f.id for f in check_selector(D, "s1", FakeResolver(z)).findings} == {"DKIM-MULTIPLE"}


def test_x8_spf_syntax_errors_are_reported():
    for rec in ("v=spf1 ip4:192.0.2.300 -all", "v=spf1 ip4:10.0.0.0/33 -all", "v=spf1 ip4 -all",
                "v=spf1 ip6:zz -all", "v=spf1 -redirect=x.example",
                "v=spf1 redirect=a.example redirect=b.example", "v=spf1 include -all"):
        _, ids = spf_ids(rec)
        assert "SPF-SYNTAX" in ids, rec


def test_x9_plan_states_requests_not_receiver_outcomes():
    md = render_plan(build_plan(run_with_dmarc(f"v=DMARC1; p=none; rua=mailto:dmarc@{D}")))
    assert "All failing mail is quarantined" not in md and "Failing mail is rejected" not in md
    assert "local policy" in md


def test_x10_readme_lists_every_finding_id_the_code_can_emit():
    code_ids = set()
    for p in (ROOT / "src" / "mailaudit").glob("*.py"):
        code_ids |= set(re.findall(r'"((?:SPF|DMARC|DKIM|MTASTS|TLSRPT)-[A-Z0-9-]+)"', p.read_text("utf-8")))
    readme = (ROOT / "README.md").read_text("utf-8")
    assert {i for i in code_ids if f"`{i}`" not in readme} == set()


def test_x12_no_unsourced_receiver_behavior_claims():
    text = (ROOT / "README.md").read_text("utf-8") + "".join(
        p.read_text("utf-8") for p in (ROOT / "src" / "mailaudit").glob("*.py"))
    assert "common choice" not in text and "Many receivers" not in text


def test_a1_dmarc_keywords_are_case_insensitive():
    r = check_dmarc(D, FakeResolver({f"_dmarc.{D}": {"TXT": [f"v=DMARC1; P=REJECT; rua=mailto:dmarc@{D}"]}}))
    assert r.findings == []


def test_a2_keys_between_1024_and_2048_bits_are_reported():
    z = {f"s1._domainkey.{D}": {"TXT": [f"v=DKIM1; p={rsa_key_b64(1536)}"]}}
    f = check_selector(D, "s1", FakeResolver(z)).findings
    assert [x.id for x in f] == ["DKIM-1024"] and "1536" in f[0].title


def test_a3_odd_inputs_do_not_crash():
    check_dmarc(D, FakeResolver({f"_dmarc.{D}": {"TXT": ["v=DMARC1; p=reject; pct=²"]}}))
    spf_ids("v=spf1 mx -all", {D: {"TXT": ["v=spf1 mx -all"], "MX": [""]}})


# Recheck of 2026-11-30, tags (y1)..(y5): defects introduced by the first fix batch.

def test_y1_a_syntax_error_does_not_hide_the_rest_of_the_record():
    eleven = " ".join(f"include:inc{i}.esp.example" for i in range(11))
    r, ids = spf_ids(f"v=spf1 {eleven} ip4:192.0.2.300 -all")
    assert r.lookups == 11 and {"SPF-SYNTAX", "SPF-LOOKUP-LIMIT"} <= ids
    _, ids = spf_ids("v=spf1 include:_spf.esp.example ip4:192.0.2.300 +all")
    assert {"SPF-SYNTAX", "SPF-PASS-ALL"} <= ids


def test_y2_dns_errors_on_a_mx_exists_targets_are_reported():
    z = {**SHARED, D: {"TXT": ["v=spf1 a:err.h.example mx:err.m.example exists:err.e.example -all"]}}
    r = check_spf(D, FakeResolver(z, failing=frozenset({"err.h.example", "err.m.example", "err.e.example"})))
    assert {f.key for f in r.findings} == {"SPF-DNS-ERROR:err.h.example", "SPF-DNS-ERROR:err.m.example",
                                           "SPF-DNS-ERROR:err.e.example"}


def test_y3_plan_does_not_mark_fixes_done_while_blockers_are_open():
    z = {**SHARED, **baseline(D), D: {"TXT": ["v=spf1 +all"]}}
    p = build_plan(audit(D, FakeResolver(z), ["s1"], "2026-11-30"))
    assert p.stages[0].status == "open" and "blockers open" in render_plan(p)


def test_y4_missing_rua_comes_from_the_finding_not_a_substring():
    assert not build_plan(run_with_dmarc("v=DMARC1; p=reject; rua = mailto:x@acme.example")).missing_rua
    assert build_plan(run_with_dmarc("v=DMARC1; p=reject; rua=")).missing_rua


def test_y5_dotted_netmask_prefix_is_a_syntax_error():
    _, ids = spf_ids("v=spf1 ip4:192.0.2.0/255.255.255.0 -all")
    assert "SPF-SYNTAX" in ids


def test_y6_unreadable_dmarc_is_shown_as_unknown_and_the_plan_asks_for_a_rerun():
    from mailaudit.report import render_report
    z = {**SHARED, **baseline(D)}
    run = audit(D, FakeResolver(z, failing=frozenset({f"_dmarc.{D}"})), ["s1"], "2026-11-30")
    assert "| DMARC record | unknown (DNS error) |" in render_report(run)
    p = build_plan(run)
    assert "current" not in [s.status for s in p.stages] and "Re-run the audit" in render_plan(p)


def test_y7_plan_reads_pct_as_a_number_and_flags_an_invalid_one():
    def current(rec):
        return [s.status for s in build_plan(run_with_dmarc(rec)).stages].index("current")
    assert current(f"v=DMARC1; p=quarantine; pct=0100; rua=mailto:dmarc@{D}") == 3
    assert current(f"v=DMARC1; p=quarantine; pct=050; rua=mailto:dmarc@{D}") == 2
    for bad in ("abc", "150", "", "²"):
        p = build_plan(run_with_dmarc(f"v=DMARC1; p=quarantine; pct={bad}; rua=mailto:dmarc@{D}"))
        assert [s.status for s in p.stages].index("current") == 2  # never "quarantine all" done
        assert "Fix pct= first" in render_plan(p)
    assert "Fix pct=" not in render_plan(build_plan(run_with_dmarc(
        f"v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@{D}")))
    for policy in ("none", "reject"):  # the line shows whatever the policy
        assert "Fix pct= first" in render_plan(build_plan(run_with_dmarc(
            f"v=DMARC1; p={policy}; pct=abc; rua=mailto:dmarc@{D}")))


def test_y8_a_huge_pct_is_invalid_not_a_crash():
    huge = "1" * 5000  # int() refuses strings over 4300 digits on Python 3.11+
    rec = f"v=DMARC1; p=quarantine; pct={huge}; rua=mailto:dmarc@{D}"
    run = run_with_dmarc(rec)
    assert any(f.id == "DMARC-INVALID" and f.subject == "pct" for f in run.findings)
    p = build_plan(run)
    assert [s.status for s in p.stages].index("current") == 2
    assert "Fix pct= first" in render_plan(p)
    leading = "0" * 5000 + "100"  # leading zeros alone still read as 100, as before
    assert not any(f.id == "DMARC-INVALID" for f in run_with_dmarc(
        f"v=DMARC1; p=quarantine; pct={leading}; rua=mailto:dmarc@{D}").findings)

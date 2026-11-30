"""Header reader: why a received message passed or failed DMARC (S5).

Tags: (h1)..(h9). Fixtures are fictitious (.example names, documentation IPs).
"""
from pathlib import Path

from mailaudit.headers import analyze, render_markdown

FIX = Path(__file__).parent / "fixtures" / "headers"
TRUSTED = "mx.receiver.example"


def load(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def text(v) -> str:
    return "\n".join(v.reasons)


def test_h1_esp_bounce_and_esp_dkim_fail_dmarc_with_both_reasons():
    v = analyze(load("esp-unaligned.eml"), authserv_id=TRUSTED)
    assert v.from_domain == "acme.example"
    assert v.spf_result == "pass"
    assert v.spf_domain == "bounce.esp.example"
    assert v.spf_aligned is False
    assert [(s.domain, s.selector, s.result, s.aligned) for s in v.dkim] == [
        ("esp.example", "s1", "pass", False)
    ]
    assert v.dmarc == "fail"
    reasons = text(v)
    assert ("SPF passed for bounce.esp.example, which is not aligned with "
            "acme.example (relaxed)") in reasons
    assert "DKIM passed for esp.example (selector s1), which is not aligned with acme.example (relaxed)" in reasons
    assert "No aligned pass: DMARC fails" in reasons
    assert v.receiver_dmarc == "fail"
    assert v.disagreement is False


def test_h2_dkim_on_subdomain_aligns_relaxed_but_not_strict():
    relaxed = analyze(load("esp-subdomain-dkim.eml"), authserv_id=TRUSTED)
    assert [(s.domain, s.result, s.aligned) for s in relaxed.dkim] == [
        ("mail.acme.example", "pass", True)
    ]
    assert relaxed.dmarc == "pass"
    assert "DKIM passed for mail.acme.example (selector esp2026), aligned with acme.example (relaxed)" in text(relaxed)

    strict = analyze(load("esp-subdomain-dkim.eml"), authserv_id=TRUSTED, adkim="s")
    assert strict.dkim[0].aligned is False
    assert strict.dmarc == "fail"
    assert "not aligned with acme.example (strict)" in text(strict)


def test_h3_forged_authentication_results_above_trusted_one_is_ignored():
    v = analyze(load("forged-ar-on-top.eml"), authserv_id=TRUSTED)
    assert v.authserv_id == TRUSTED
    assert v.authserv_assumed is False
    assert v.ignored_results == 1
    assert v.spf_result == "fail"
    assert v.spf_domain == "lookalike.example"
    assert v.dmarc == "fail"
    assert all(s.domain != "acme.example" for s in v.dkim)
    assert any("1 Authentication-Results header" in n and "ignored" in n for n in v.notes)


def test_h3_without_authserv_id_topmost_header_is_used_and_stated():
    v = analyze(load("forged-ar-on-top.eml"))
    assert v.authserv_id == "mx.forged.example"
    assert v.authserv_assumed is True
    assert any("topmost Authentication-Results" in n and "mx.forged.example" in n for n in v.notes)
    assert "topmost Authentication-Results" in render_markdown(v)


def test_h4_null_mailfrom_uses_helo_and_says_so():
    v = analyze(load("null-mailfrom.eml"), authserv_id=TRUSTED)
    assert v.spf_identity == "helo"
    assert v.spf_domain == "mta.acme.example"
    assert v.spf_aligned is True
    assert v.dmarc == "pass"
    assert any("MAIL FROM was empty" in n and "HELO" in n for n in v.notes)


def test_h5_receiver_dmarc_disagreeing_with_computed_verdict_is_flagged():
    v = analyze(load("receiver-disagrees.eml"), authserv_id=TRUSTED)
    assert v.dmarc == "fail"
    assert v.receiver_dmarc == "pass"
    assert v.disagreement is True
    assert "The receiver reported dmarc=pass, but these headers compute fail" in text(v)
    assert "dmarc=pass" in render_markdown(v)


def test_h6_missing_from_is_stated():
    v = analyze(load("no-from.eml"), authserv_id=TRUSTED)
    assert v.from_domain is None
    assert v.dmarc == "undetermined"
    assert "No From header" in text(v)


def test_h6_two_from_addresses_are_stated():
    v = analyze(load("two-from.eml"), authserv_id=TRUSTED)
    assert v.from_domain is None
    assert v.dmarc == "undetermined"
    assert "2 addresses in From" in text(v)
    assert "RFC 7489 §6.6.1" in text(v)


def test_h7_signature_without_receiver_result_is_not_evaluated():
    v = analyze(load("received-spf-only.eml"), authserv_id=TRUSTED)
    assert [(s.domain, s.selector, s.result) for s in v.dkim] == [
        ("acme.example", "sel2026", None)
    ]
    assert "DKIM signature d=acme.example s=sel2026 was not evaluated by the receiver" in text(v)
    assert any("not verified cryptographically" in n for n in v.notes)


def test_h8_received_spf_is_a_fallback_only_without_an_authserv_id():
    # Changed after the 2026-11-30 refutation: Received-SPF carries no authserv-id,
    # so it is ignored when the caller asks to trust one receiver.
    v = analyze(load("received-spf-only.eml"))
    assert v.spf_source == "received-spf"
    assert v.spf_result == "pass"
    assert v.spf_domain == "acme.example"
    assert v.spf_aligned is True
    assert any("can be forged" in n for n in v.notes)
    v = analyze(load("received-spf-only.eml"), authserv_id=TRUSTED)
    assert v.spf_source is None


def test_h9_markdown_states_authentication_is_one_input_to_filtering():
    md = render_markdown(analyze(load("esp-unaligned.eml"), authserv_id=TRUSTED))
    assert "acme.example" in md
    assert "DMARC: fail" in md
    assert ("Authentication is one input to filtering; sender reputation and "
            "content also count.") in md

"""DMARC policy discovery (RFC 7489 §6.6.3), tags (d1)..(d3)."""
from mailaudit.dmarc import check_dmarc
from mailaudit.resolver import FakeResolver

ORG = {"_dmarc.acme.example": {"TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc@acme.example"]}}


def test_d1_subdomain_without_record_uses_the_org_domain_record():
    r = check_dmarc("news.acme.example", FakeResolver(dict(ORG)))
    assert r.found_at == "_dmarc.acme.example" and r.findings == []


def test_d2_non_dmarc_txt_at_the_subdomain_is_discarded_before_the_fallback():
    z = {**ORG, "_dmarc.news.acme.example": {"TXT": ["google-site-verification=abc"]}}
    r = check_dmarc("news.acme.example", FakeResolver(z))
    assert r.found_at == "_dmarc.acme.example"


def test_d4_sp_on_a_subdomain_record_is_not_reported():
    # RFC 7489 §6.3: "sp" is ignored for records published on subdomains.
    z = {**ORG, "_dmarc.news.acme.example": {"TXT": [
        "v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@acme.example"]}}
    r = check_dmarc("news.acme.example", FakeResolver(z))
    assert r.findings == []


def test_d3_two_records_at_the_subdomain_do_not_fall_back():
    z = {**ORG, "_dmarc.news.acme.example": {"TXT": ["v=DMARC1; p=none", "v=DMARC1; p=reject"]}}
    r = check_dmarc("news.acme.example", FakeResolver(z))
    assert [f.id for f in r.findings] == ["DMARC-MULTIPLE"]

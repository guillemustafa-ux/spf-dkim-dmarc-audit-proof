"""SPF lookup counting proven with concrete records (RFC 7208 §4.6.4).

Tags: (c1)..(c9). A footgun that breaks counting must turn at least one red.
"""
from mailaudit.resolver import FakeResolver
from mailaudit.spf import check_spf


def run(z, domain="acme.example"):
    return check_spf(domain, FakeResolver(z))


def ids(result):
    return {f.id for f in result.findings}


def includes(n, prefix="inc"):
    """Zone with n include targets, each a terminal record with only ip4."""
    z = {}
    for i in range(n):
        z[f"{prefix}{i}.example"] = {"TXT": [f"v=spf1 ip4:192.0.2.{i} -all"]}
    return z


def test_c1_exactly_ten_lookups_is_within_limit():
    z = includes(10)
    terms = " ".join(f"include:inc{i}.example" for i in range(10))
    z["acme.example"] = {"TXT": [f"v=spf1 {terms} -all"]}
    r = run(z)
    assert r.lookups == 10
    assert "SPF-LOOKUP-LIMIT" not in ids(r)


def test_c2_eleven_lookups_exceeds_limit():
    z = includes(11)
    terms = " ".join(f"include:inc{i}.example" for i in range(11))
    z["acme.example"] = {"TXT": [f"v=spf1 {terms} -all"]}
    r = run(z)
    assert r.lookups == 11
    f = [f for f in r.findings if f.id == "SPF-LOOKUP-LIMIT"]
    assert len(f) == 1 and f[0].severity == "critical"
    assert "11" in f[0].evidence


def test_c3_nested_includes_are_counted():
    # root: include:mid (1); mid: include:inc0..inc8 (9) + a (1) = 11 in total
    z = includes(9)
    inner = " ".join(f"include:inc{i}.example" for i in range(9))
    z["mid.example"] = {"TXT": [f"v=spf1 {inner} a -all"], "A": ["192.0.2.50"]}
    z["acme.example"] = {"TXT": ["v=spf1 include:mid.example -all"]}
    r = run(z)
    assert r.lookups == 11
    assert "SPF-LOOKUP-LIMIT" in ids(r)


def test_c4_ip4_ip6_all_do_not_count():
    z = {"acme.example": {"TXT": [
        "v=spf1 ip4:192.0.2.1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"]}}
    r = run(z)
    assert r.lookups == 0
    assert ids(r) == set()


def test_c5_each_lookup_mechanism_counts_once():
    z = {
        "acme.example": {"TXT": [
            "v=spf1 a mx ptr exists:check.acme.example include:esp.example -all"],
            "A": ["192.0.2.1"], "MX": ["10 mx1.acme.example"]},
        "mx1.acme.example": {"A": ["192.0.2.2"]},
        "check.acme.example": {"A": ["127.0.0.2"]},
        "esp.example": {"TXT": ["v=spf1 ip4:198.51.100.0/24 -all"]},
    }
    r = run(z)
    assert r.lookups == 5  # a, mx, ptr, exists, include


def test_c6_redirect_counts_only_without_all():
    z = {
        "acme.example": {"TXT": ["v=spf1 ip4:192.0.2.1 redirect=_spf.esp.example"]},
        "_spf.esp.example": {"TXT": ["v=spf1 ip4:198.51.100.0/24 -all"]},
    }
    assert run(z).lookups == 1
    z["acme.example"] = {"TXT": ["v=spf1 ip4:192.0.2.1 -all redirect=_spf.esp.example"]}
    assert run(z).lookups == 0  # RFC 7208 §6.1: redirect is ignored when "all" is present


def test_c7_mx_with_eleven_hosts_is_permerror():
    hosts = [f"{10 + i} mx{i}.acme.example" for i in range(11)]
    z = {"acme.example": {"TXT": ["v=spf1 mx -all"], "MX": hosts}}
    for i in range(11):
        z[f"mx{i}.acme.example"] = {"A": [f"192.0.2.{i + 1}"]}
    r = run(z)
    assert r.lookups == 1
    assert "SPF-MX-LIMIT" in ids(r)
    hosts.pop()
    z["acme.example"]["MX"] = hosts
    assert "SPF-MX-LIMIT" not in ids(run(z))


def test_c8_three_void_lookups_exceed_the_limit_of_two():
    z = {"acme.example": {"TXT": [
        "v=spf1 a:gone1.acme.example a:gone2.acme.example a:gone3.acme.example -all"]}}
    r = run(z)
    assert r.voids == 3
    assert "SPF-VOID-LIMIT" in ids(r)
    z["acme.example"] = {"TXT": ["v=spf1 a:gone1.acme.example a:gone2.acme.example -all"]}
    r = run(z)
    assert r.voids == 2
    assert "SPF-VOID-LIMIT" not in ids(r)


def test_c9_include_without_spf_record_is_permerror_and_void():
    z = {"acme.example": {"TXT": ["v=spf1 include:old-esp.example -all"]}}
    r = run(z)
    assert r.lookups == 1 and r.voids == 1
    f = [f for f in r.findings if f.id == "SPF-TARGET-NONE"]
    assert len(f) == 1 and f[0].subject == "old-esp.example"

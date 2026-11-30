"""DMARC aggregate (rua) reader (S13, RFC 7489 Appendix C).

Tags: (r1)..(r8). Compressed inputs are built in tmp_path from the .xml
fixtures; nothing binary is committed.
"""
import gzip
import zipfile
from pathlib import Path

import pytest

from mailaudit import rua
from mailaudit.rua import RuaError, read_reports, render_markdown

FIX = Path(__file__).parent / "fixtures" / "rua"
A = FIX / "report-receiver-a.xml"
B = FIX / "report-receiver-b.xml"


def failing(summary):
    return [(r.source_ip, r.header_from, r.failing, r.total) for r in summary.failing]


def snapshot(summary):
    return (summary.reports, summary.messages, sorted(summary.domains), summary.policy,
            [(r.source_ip, r.header_from, r.total, r.failing, r.dkim_only, r.spf_only, r.both)
             for r in summary.sources])


def test_r1_source_failing_both_is_listed_with_its_count():
    s = read_reports([A])
    assert failing(s) == [("203.0.113.5", "acme.example", 40, 40)]


def test_r2_forwarder_passing_dkim_only_is_not_failing():
    s = read_reports([A])
    fwd = next(r for r in s.sources if r.source_ip == "198.51.100.7")
    assert (fwd.total, fwd.failing, fwd.dkim_only, fwd.spf_only, fwd.both) == (9, 0, 9, 0, 0)
    assert all(r.source_ip != "198.51.100.7" for r in s.failing)


def test_r3_gz_and_zip_read_the_same_as_plain(tmp_path):
    gz = tmp_path / "a.xml.gz"
    gz.write_bytes(gzip.compress(A.read_bytes()))
    zp = tmp_path / "ab.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(A, "a.xml")
        z.write(B, "b.xml")
        z.writestr("readme.txt", "not a report")
    assert snapshot(read_reports([gz])) == snapshot(read_reports([A]))
    assert snapshot(read_reports([zp])) == snapshot(read_reports([A, B]))


@pytest.mark.parametrize("kind", ["gz", "zip"])
def test_r4_file_over_the_decompressed_size_cap_is_refused(tmp_path, kind):
    bomb = b"<feedback>" + b" " * (rua.MAX_DECOMPRESSED_BYTES + 1) + b"</feedback>"
    path = tmp_path / f"bomb.{kind}"
    if kind == "gz":
        path.write_bytes(gzip.compress(bomb, compresslevel=1))
    else:
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("bomb.xml", bomb)
    assert path.stat().st_size < 1_000_000  # small on disk, huge once inflated
    with pytest.raises(RuaError, match="50 MB"):
        read_reports([path])


def test_r5_totals_across_two_reports_add_up_exactly():
    s = read_reports([A, B])
    assert s.reports == 2
    assert s.messages == 209
    assert s.domains == {"acme.example"}
    assert failing(s) == [
        ("203.0.113.5", "acme.example", 45, 45),
        ("198.51.100.200", "acme.example", 2, 2),
    ]
    own = next(r for r in s.sources if r.source_ip == "192.0.2.10")
    assert (own.total, own.both) == (150, 150)
    v6 = next(r for r in s.sources if r.source_ip == "2001:db8::25")
    assert (v6.total, v6.spf_only, v6.failing) == (3, 3, 0)
    assert {p["p"] for p in s.policy} == {"none"}
    assert {p["domain"] for p in s.policy} == {"acme.example"}


def test_r6_external_entity_is_never_resolved(tmp_path):
    evil = tmp_path / "evil.xml"
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET-CONTENT", encoding="utf-8")
    evil.write_text(
        f'<?xml version="1.0"?><!DOCTYPE feedback [<!ENTITY x SYSTEM "{secret.as_uri()}">]>'
        "<feedback><record><row><source_ip>&x;</source_ip><count>1</count></row></record></feedback>",
        encoding="utf-8",
    )
    with pytest.raises(RuaError):
        read_reports([evil])


def test_r7_old_expat_is_refused(monkeypatch):
    monkeypatch.setattr(rua.pyexpat, "EXPAT_VERSION", "expat_2.4.0")
    with pytest.raises(RuaError, match="2.4.1"):
        read_reports([A])


def test_r8_markdown_lists_sources_by_failing_count_and_the_forwarding_note():
    md = render_markdown(read_reports([A, B]))
    assert "## acme.example" in md
    assert md.index("203.0.113.5") < md.index("198.51.100.200") < md.index("192.0.2.10")
    assert "| 203.0.113.5 | 45 | 45 | 0 | 0 | 0 |" in md
    assert ("A source that passes on DKIM only usually survives forwarding, while one "
            "that passes on SPF only usually does not") in md

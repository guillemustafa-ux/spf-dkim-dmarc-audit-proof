"""MTA-STS (RFC 8461) and TLS-RPT (RFC 8460) DNS records: presence and syntax only.

The MTA-STS policy file served over HTTPS is not fetched.
"""
from __future__ import annotations

import re

from .dmarc import parse_tags
from .findings import Finding
from .resolver import ERROR, Resolver

_STS_ID = re.compile(r"^[A-Za-z0-9]{1,32}$")


def _dns_error(name: str, ans) -> Finding:
    return Finding("MTASTS-DNS-ERROR", "info", "DNS error: the record could not be read",
                   f"{name}: {', '.join(ans.records)}", "RFC 8461 §3.1, RFC 8460 §3",
                   "Re-run; a timeout is not the same as a missing record.", subject=name)


def check_mtasts(domain: str, resolver: Resolver) -> list[Finding]:
    out: list[Finding] = []
    name = f"_mta-sts.{domain}"
    ans = resolver.query(name, "TXT")
    recs = [t for t in ans.records if t.strip().startswith("v=STSv1")] if ans.status == "ok" else []
    if ans.status == ERROR:
        out.append(_dns_error(name, ans))
    elif not recs:
        out.append(Finding("MTASTS-MISSING", "info", "No MTA-STS record (optional)",
                           f"{name}: none", "RFC 8461 §3.1",
                           "Optional: publish an MTA-STS policy to require TLS for inbound mail."))
    else:
        tags = dict(parse_tags(recs[0]))
        if len(recs) > 1 or not _STS_ID.match(tags.get("id", "")):
            out.append(Finding("MTASTS-SYNTAX", "low", "MTA-STS record is malformed",
                               f"{name}: " + " | ".join(recs), "RFC 8461 §3.1",
                               "Publish one record: v=STSv1; id=<1-32 letters or digits>."))
    name = f"_smtp._tls.{domain}"
    ans = resolver.query(name, "TXT")
    recs = [t for t in ans.records if t.strip().startswith("v=TLSRPTv1")] if ans.status == "ok" else []
    if ans.status == ERROR:
        out.append(_dns_error(name, ans))
    elif not recs:
        out.append(Finding("TLSRPT-MISSING", "info", "No TLS-RPT record (optional)",
                           f"{name}: none", "RFC 8460 §3",
                           "Optional: publish v=TLSRPTv1; rua=mailto:<addr> to receive TLS reports."))
    else:
        tags = dict(parse_tags(recs[0]))
        if len(recs) > 1 or not tags.get("rua", "").startswith(("mailto:", "https:")):
            out.append(Finding("TLSRPT-SYNTAX", "low", "TLS-RPT record is malformed",
                               f"{name}: " + " | ".join(recs), "RFC 8460 §3",
                               "Publish one record: v=TLSRPTv1; rua=mailto:<addr>."))
    return out

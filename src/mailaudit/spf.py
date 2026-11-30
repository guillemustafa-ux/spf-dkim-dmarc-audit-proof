"""Static SPF audit (RFC 7208).

The record is walked the way an evaluator would walk it for a client IP that
matches no term (the worst case), so every DNS-querying term is counted:
include, a, mx, ptr, exists and redirect (§4.6.4). ip4, ip6 and all make no
query and are not counted. Targets are resolved as for an IPv4 client (A).
Macro targets ("%{...}") are counted but cannot be expanded offline.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from .findings import Finding
from .resolver import ERROR, Resolver

LOOKUP_LIMIT = 10
VOID_LIMIT = 2
MX_LIMIT = 10
MAX_DEPTH = 20

_MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
_TERM = re.compile(r"^([+\-~?]?)([a-z0-9]+)(?::([^/]*))?(/.*)?$", re.I)
_MODIFIER_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9\-_.]*$")  # RFC 7208 §12 "name"


def spf_records(txt: tuple[str, ...]) -> list[str]:
    """TXT strings that are SPF records: "v=spf1" then a space or the end (§4.5)."""
    out = []
    for t in txt:
        s = t.strip()
        if s.lower() == "v=spf1" or s.lower().startswith("v=spf1 "):
            out.append(s)
    return out


@dataclass
class SpfResult:
    record: str | None
    lookups: int = 0
    voids: int = 0
    findings: list[Finding] = field(default_factory=list)
    trace: list[str] = field(default_factory=list)  # one line per counted lookup

    def observations(self) -> dict:
        return {"spf_record": self.record, "spf_lookups": self.lookups,
                "spf_void_lookups": self.voids}


class _Walk:
    def __init__(self, resolver: Resolver, result: SpfResult) -> None:
        self.r = resolver
        self.res = result
        self.path: list[str] = []

    def add(self, finding: Finding) -> None:
        if finding.key not in {f.key for f in self.res.findings}:
            self.res.findings.append(finding)

    def count(self, where: str, term: str) -> None:
        self.res.lookups += 1
        self.res.trace.append(f"{self.res.lookups}. {where}: {term}")

    def void(self, answer) -> None:
        if answer.void:
            self.res.voids += 1

    def lookup(self, name: str, rtype: str, term: str):
        """Query a mechanism target; count a void answer, report a DNS error."""
        ans = self.r.query(name, rtype)
        self.void(ans)
        if ans.status == ERROR:
            self.add(Finding("SPF-DNS-ERROR", "medium", f"DNS error resolving the target of {term}",
                             f"{name} {rtype}: {', '.join(ans.records)}", "RFC 7208 §5",
                             "Re-run; a timeout is not the same as a name with no records.",
                             subject=name))
        return ans

    def fetch(self, domain: str, via: str) -> str | None:
        """SPF record of an include or redirect target; findings on failure."""
        ans = self.r.query(domain, "TXT")
        self.void(ans)
        recs = spf_records(ans.records) if ans.status == "ok" else []
        if ans.status == ERROR:
            self.add(Finding("SPF-DNS-ERROR", "medium", f"DNS error resolving {via} target",
                             f"{domain}: {', '.join(ans.records)}", "RFC 7208 §5.2",
                             "Check that the target's name servers answer TXT queries.",
                             subject=domain))
            return None
        if not recs:
            self.add(Finding(
                "SPF-TARGET-NONE", "critical", f"{via} target has no SPF record (permerror)",
                f"{via}{':' if via == 'include' else '='}{domain} -> no v=spf1 TXT record",
                "RFC 7208 §5.2, §6.1",
                f"Remove {via}{':' if via == 'include' else '='}{domain} or point it at the "
                "sender's current SPF record.",
                subject=domain))
            return None
        if len(recs) > 1:
            self.add(Finding(
                "SPF-MULTIPLE", "critical", "More than one SPF record (permerror)",
                f"{domain}: " + " | ".join(recs), "RFC 7208 §4.5",
                "Merge the records into one v=spf1 TXT record.", subject=domain))
            return None
        return recs[0]

    def walk(self, domain: str, record: str, depth: int = 0) -> str | None:
        """Walk one record; return the qualifier of its effective 'all', if any."""
        if depth > MAX_DEPTH or domain in self.path:
            self.res.lookups = max(self.res.lookups, LOOKUP_LIMIT + 1)
            self.res.trace.append(f"loop or depth limit at {domain}")
            return None
        self.path.append(domain)
        try:
            return self._walk(domain, record, depth)
        finally:
            self.path.pop()

    def syntax(self, domain: str, term: str, why: str) -> None:
        self.add(Finding("SPF-SYNTAX", "critical", f"Malformed SPF term: {why} (permerror)",
                         f"{domain}: {term!r}", "RFC 7208 §4.6, §5, §6",
                         "Fix or remove the term; any syntax error makes the whole record permerror.",
                         subject=f"{domain} {term}"))

    def _walk(self, domain: str, record: str, depth: int) -> str | None:
        all_q: str | None = None
        redirect: str | None = None
        modifiers: dict[str, int] = {}
        mechanisms = []
        # Pass 1: syntax of every term (§4.6: validated before any evaluation).
        for term in record.split()[1:]:
            if "=" in term.split(":", 1)[0]:
                name, _, value = term.partition("=")
                if not _MODIFIER_NAME.match(name):
                    self.syntax(domain, term, "invalid modifier name")
                    continue
                modifiers[name.lower()] = modifiers.get(name.lower(), 0) + 1
                if name.lower() == "redirect":
                    redirect = value
                continue  # exp= and unknown modifiers are ignored (§6)
            m = _TERM.match(term)
            if not m or m.group(2).lower() not in _MECHANISMS:
                self.syntax(domain, term, "unknown mechanism")
                continue
            mech, arg, cidr = m.group(2).lower(), m.group(3), m.group(4) or ""
            if mech in ("ip4", "ip6"):
                if cidr and not re.fullmatch(r"/\d{1,3}", cidr):  # ABNF: "/" 1*DIGIT, no netmask
                    self.syntax(domain, term, f"invalid {mech} prefix")
                    continue
                try:
                    net = (ipaddress.IPv4Network if mech == "ip4" else ipaddress.IPv6Network)
                    net(f"{arg}{cidr}", strict=False)
                except (ValueError, TypeError):
                    self.syntax(domain, term, f"invalid {mech} address or prefix")
                    continue
            if mech in ("include", "exists") and not arg:
                self.syntax(domain, term, f"{mech} needs a domain")
                continue
            mechanisms.append((term, m))
        for name in ("redirect", "exp"):
            if modifiers.get(name, 0) > 1:
                self.syntax(domain, f"{name}=", f"{name} appears more than once")
        # Pass 2: evaluation order; nothing after the first "all" is tested (§5.1). A syntax
        # error already makes the record permerror; the well-formed terms are still walked so
        # every other defect in the record is reported too.
        for i, (term, m) in enumerate(mechanisms):
            qual = m.group(1) or "+"
            mech = m.group(2).lower()
            target = (m.group(3) or domain).rstrip(".")
            if mech == "all":
                all_q = qual
                rest = [t for t, _ in mechanisms[i + 1:]]
                if rest:
                    self.add(Finding("SPF-AFTER-ALL", "info", "Terms after 'all' are never evaluated",
                                     f"{domain}: " + " ".join(rest), "RFC 7208 §5.1",
                                     "Move these terms before 'all' or remove them.", subject=domain))
                if depth > 0 and qual == "+":
                    self.add(Finding(
                        "SPF-PASS-ALL", "critical",
                        "An included record ends in +all, so the include matches every sender",
                        f"{domain}: {record}", "RFC 7208 §5.1, §5.2",
                        f"Replace the include of {domain}; it authorizes the whole internet.",
                        subject=domain))
                break
            if mech in ("ip4", "ip6"):
                continue
            self.count(domain, term)
            if "%" in target:
                self.add(Finding("SPF-MACRO", "info", "Macro target not expanded offline",
                                 f"{domain}: {term}", "RFC 7208 §7",
                                 "Review the macro by hand; its lookups are counted, not resolved.",
                                 subject=f"{domain} {term}"))
                continue
            if mech == "include":
                sub = self.fetch(target, "include")
                if sub is not None:
                    self.walk(target, sub, depth + 1)
            elif mech in ("a", "exists"):
                self.lookup(target, "A", term)
            elif mech == "ptr":
                self.add(Finding("SPF-PTR", "medium", "ptr mechanism used",
                                 f"{domain}: {term}", "RFC 7208 §5.5",
                                 "Replace ptr with ip4/ip6 or a/mx terms; ptr SHOULD NOT be used.",
                                 subject=domain))
            elif mech == "mx":
                ans = self.lookup(target, "MX", term)
                hosts = [h.split()[-1] for h in ans.records if h.split()] if ans.status == "ok" else []
                if len(hosts) > MX_LIMIT:
                    self.add(Finding(
                        "SPF-MX-LIMIT", "critical", f"mx resolves to more than {MX_LIMIT} hosts (permerror)",
                        f"{domain}: {term} -> {len(hosts)} MX hosts", "RFC 7208 §4.6.4",
                        "List the sending IPs with ip4/ip6 instead of mx.", subject=target))
                # The MX hosts' own addresses are not resolved: the limit above only needs the count.
        if all_q is None and redirect:
            self.count(domain, f"redirect={redirect}")
            if "%" in redirect:
                self.add(Finding("SPF-MACRO", "info", "Macro target not expanded offline",
                                 f"{domain}: redirect={redirect}", "RFC 7208 §7",
                                 "Review the macro by hand; its lookups are counted, not resolved.",
                                 subject=f"{domain} redirect={redirect}"))
                return "redirect"
            sub = self.fetch(redirect.rstrip("."), "redirect")
            if sub is None:
                return "redirect"  # the failure is already a finding (permerror, §6.1)
            all_q = self.walk(redirect.rstrip("."), sub, depth + 1)
        return all_q


def check_spf(domain: str, resolver: Resolver) -> SpfResult:
    ans = resolver.query(domain, "TXT")
    if ans.status == ERROR:
        res = SpfResult(None)
        res.findings.append(Finding("SPF-DNS-ERROR", "medium", "DNS error reading the SPF record",
                                    f"{domain}: {', '.join(ans.records)}", "RFC 7208 §4.4",
                                    "Re-run; if it persists, check the domain's name servers.",
                                    subject=domain))
        return res
    recs = spf_records(ans.records)
    if not recs:
        return SpfResult(None, findings=[Finding(
            "SPF-MISSING", "high", "No SPF record",
            f"{domain}: no TXT record starting with v=spf1", "RFC 7208 §4.5",
            "Publish one record listing every sender, e.g. v=spf1 include:<esp> -all.")])
    if len(recs) > 1:
        return SpfResult(" | ".join(recs), findings=[Finding(
            "SPF-MULTIPLE", "critical", "More than one SPF record (permerror)",
            f"{domain}: " + " | ".join(recs), "RFC 7208 §4.5",
            "Merge the records into one v=spf1 TXT record.")])
    res = SpfResult(recs[0])
    w = _Walk(resolver, res)
    all_q = w.walk(domain, recs[0])
    if all_q is None:
        w.add(Finding("SPF-NO-ALL", "medium", "Record ends without an 'all' term or redirect",
                      recs[0], "RFC 7208 §4.7",
                      "End the record with -all (or ~all while DMARC is being rolled out); "
                      "with no match the result is neutral."))
    elif all_q == "+":
        w.add(Finding("SPF-PASS-ALL", "critical", "+all authorizes every sender on the internet",
                      recs[0], "RFC 7208 §5.1", "Replace +all with -all after listing every sender."))
    elif all_q == "?":
        w.add(Finding("SPF-NEUTRAL-ALL", "high", "?all gives no protection (neutral)",
                      recs[0], "RFC 7208 §8.2", "Replace ?all with -all, or ~all during a rollout."))
    elif all_q == "~":
        w.add(Finding("SPF-SOFTFAIL-ALL", "low", "~all: unlisted senders soft-fail, not fail",
                      recs[0], "RFC 7208 §8.5",
                      "Not an error by itself. Move to -all once every sender is listed, "
                      "knowing that RFC 7489 §10.1 warns -all can cause rejection before any "
                      "DMARC processing takes place."))
    if res.lookups > LOOKUP_LIMIT:
        w.add(Finding("SPF-LOOKUP-LIMIT", "critical",
                      f"{res.lookups} DNS-querying terms, limit is {LOOKUP_LIMIT} (permerror)",
                      f"{res.lookups} of {LOOKUP_LIMIT}: " + "; ".join(res.trace),
                      "RFC 7208 §4.6.4",
                      "Remove includes for senders no longer used, replace a/mx with ip4/ip6, "
                      "or move a sender to a subdomain with its own SPF record."))
    if res.voids > VOID_LIMIT:
        w.add(Finding("SPF-VOID-LIMIT", "high",
                      f"{res.voids} void lookups, limit is {VOID_LIMIT} (permerror where enforced)",
                      f"{res.voids} terms returned NXDOMAIN or no records", "RFC 7208 §4.6.4",
                      "Remove terms that point at names with no records."))
    return res

"""DMARC policy record audit (RFC 7489)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .findings import Finding
from .orgdomain import normalize, organizational_domain
from .resolver import ERROR, Resolver

POLICIES = ("none", "quarantine", "reject")
_RANK = {p: i for i, p in enumerate(POLICIES)}


def parse_tags(record: str) -> list[tuple[str, str]]:
    out = []
    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        k, sep, v = part.partition("=")
        out.append((k.strip(), v.strip() if sep else ""))
    return out


def is_dmarc(record: str) -> bool:
    """A DMARC record starts with the v=DMARC1 tag (§6.4, §6.6.3)."""
    tags = parse_tags(record)
    return bool(tags) and tags[0][0].lower() == "v" and tags[0][1] == "DMARC1"


def uri_domain(uri: str) -> str | None:
    u = uri.strip()
    if not u.lower().startswith("mailto:"):
        return None
    addr = u[7:].split("!", 1)[0]
    return normalize(addr.rsplit("@", 1)[1]) if "@" in addr else None


@dataclass
class DmarcResult:
    record: str | None = None
    found_at: str | None = None
    tags: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def observations(self) -> dict:
        return {"dmarc_record": self.record, "dmarc_found_at": self.found_at,
                "dmarc_policy": self.tags.get("p"), "dmarc_pct": self.tags.get("pct", "100")}


class _DnsError(Exception):
    def __init__(self, name: str, detail: str) -> None:
        super().__init__(name)
        self.name, self.detail = name, detail


def _discover(domain: str, resolver: Resolver) -> tuple[str, list[str], list[str]]:
    name = f"_dmarc.{domain}"
    ans = resolver.query(name, "TXT")
    if ans.status == ERROR:
        raise _DnsError(name, ", ".join(ans.records))
    txt = list(ans.records) if ans.status == "ok" else []
    return name, [t for t in txt if is_dmarc(t)], txt


def _dns_error(name: str, detail: str, subject: str = "") -> Finding:
    return Finding("DMARC-DNS-ERROR", "medium", "DNS error: the record could not be read",
                   f"{name}: {detail}", "RFC 7489 §6.6.3",
                   "Re-run; a timeout is not the same as a missing record. If it persists, check "
                   "the zone's name servers.", subject=subject)


def pct_value(raw: str) -> int | None:
    """pct= as an integer from 0 to 100, or None when it is not one (RFC 7489 §6.3).

    Leading zeros are accepted; the length is checked before int(), which refuses
    strings over 4300 digits on Python 3.11+.
    """
    if not (raw.isascii() and raw.isdigit()):
        return None
    digits = raw.lstrip("0") or "0"
    return int(digits) if len(digits) <= 3 and int(digits) <= 100 else None


def check_dmarc(domain: str, resolver: Resolver) -> DmarcResult:
    domain = normalize(domain)
    res = DmarcResult()

    def add(finding: Finding) -> None:
        if finding.key not in {f.key for f in res.findings}:
            res.findings.append(finding)

    org = organizational_domain(domain)
    try:
        name, recs, raw = _discover(domain, resolver)
        if not recs and org != domain:
            # §6.6.3 steps 2-3: discard non-DMARC records, then fall back to the org domain.
            sub_raw = raw
            name, recs, raw = _discover(org, resolver)
            raw = sub_raw + raw
    except _DnsError as exc:
        add(_dns_error(exc.name, exc.detail))
        return res
    discarded = [t for t in raw if "dmarc1" in t.lower() and not is_dmarc(t)]
    if len(recs) > 1:
        add(Finding("DMARC-MULTIPLE", "high", "More than one DMARC record: no policy is applied",
                    f"{name}: " + " | ".join(recs), "RFC 7489 §6.6.3",
                    "Keep exactly one v=DMARC1 record."))
        return res
    if not recs:
        if discarded:
            add(Finding("DMARC-INVALID", "high", "DMARC record is discarded: it does not start with v=DMARC1",
                        f"{name}: " + " | ".join(discarded), "RFC 7489 §6.4, §6.6.3",
                        "Put v=DMARC1 as the first tag, exactly as written."))
        else:
            add(Finding("DMARC-MISSING", "high", "No DMARC record",
                        f"{name}: no v=DMARC1 TXT record", "RFC 7489 §6.1",
                        f"Publish at {name}: v=DMARC1; p=none; rua=mailto:<reports@{domain}> "
                        "and start the staged plan."))
        return res
    res.record, res.found_at = recs[0], name
    tags = parse_tags(recs[0])
    seen: dict[str, str] = {}
    for k, v in tags:
        k = k.lower()  # §6.4: tag names and keyword values are ABNF literals (case-insensitive)
        seen.setdefault(k, v.lower() if k in ("p", "sp", "adkim", "aspf") else v)
    res.tags = seen
    policy_domain = name[len("_dmarc."):]

    p = seen.get("p")
    if p not in POLICIES:
        add(Finding("DMARC-INVALID", "high", "Missing or invalid p= tag",
                    recs[0], "RFC 7489 §6.3, §6.6.3",
                    "Set p=none, p=quarantine or p=reject. Without a valid p, receivers treat the "
                    "record as p=none only if a valid rua is present, otherwise they skip DMARC."))
    elif p == "none":
        add(Finding("DMARC-P-NONE", "medium", "p=none: monitoring only, spoofed mail is not stopped",
                    recs[0], "RFC 7489 §6.3",
                    "Read the rua reports, fix unaligned senders, then move to p=quarantine."))
    elif p == "quarantine":
        add(Finding("DMARC-P-QUARANTINE", "low", "p=quarantine: one step short of reject",
                    recs[0], "RFC 7489 §6.3",
                    "Move to p=reject once the rua reports show no legitimate source failing."))

    pct = seen.get("pct")
    if pct is not None:
        if pct_value(pct) is None:
            add(Finding("DMARC-INVALID", "high", "pct= is not an integer from 0 to 100",
                        recs[0], "RFC 7489 §6.3", "Use pct=<0-100> or remove it (default 100).",
                        subject="pct"))
        elif pct_value(pct) < 100 and p in ("quarantine", "reject"):
            add(Finding("DMARC-PCT", "medium",
                        f"pct={pct}: the policy applies to {pct}% of failing mail",
                        recs[0], "RFC 7489 §6.3, §6.6.4",
                        "Raise pct to 100 when the reports allow. Mail not selected by pct gets "
                        "normal local classification under p=quarantine, and is treated as "
                        "quarantine under p=reject."))

    sp = seen.get("sp")
    # §6.3: sp is ignored for records published on subdomains of an org domain.
    if sp is not None and p in POLICIES and organizational_domain(policy_domain) == policy_domain:
        if sp not in POLICIES:
            add(Finding("DMARC-INVALID", "high", "Invalid sp= tag", recs[0], "RFC 7489 §6.3",
                        "Use sp=none, sp=quarantine or sp=reject.", subject="sp"))
        elif _RANK[sp] < _RANK[p]:
            add(Finding("DMARC-SP-WEAKER", "medium",
                        f"sp={sp} is weaker than p={p}: subdomains can be spoofed",
                        recs[0], "RFC 7489 §6.3",
                        f"Remove sp= (it defaults to p) or set sp={p}."))

    rua = [u for u in seen.get("rua", "").split(",") if u.strip()]
    ruf = [u for u in seen.get("ruf", "").split(",") if u.strip()]
    if not rua:
        add(Finding("DMARC-NO-RUA", "medium", "No rua: no aggregate reports to steer the rollout",
                    recs[0], "RFC 7489 §6.3, §7.2",
                    f"Add rua=mailto:<reports@{policy_domain}>."))
    if ruf:
        add(Finding("DMARC-RUF", "info", "ruf= requests failure reports",
                    recs[0], "RFC 7489 §7.3, §9",
                    "Receivers send them only if willing to (RFC 7489 §7.3), and individual "
                    "reports can contain message content (§9.1). Keep only if you need them and "
                    "can protect them."))
    for uri in rua + ruf:
        dest = uri_domain(uri)
        if dest is None:
            add(Finding("DMARC-INVALID", "high", "Reporting URI is not a mailto: URI",
                        uri.strip(), "RFC 7489 §6.2", "Use mailto:addr@domain.", subject=uri.strip()))
            continue
        if organizational_domain(dest) == organizational_domain(policy_domain):
            continue
        auth = f"{policy_domain}._report._dmarc.{dest}"
        a = resolver.query(auth, "TXT")
        if a.status == ERROR:
            add(_dns_error(auth, ", ".join(a.records), subject=dest))
            continue
        if not (a.status == "ok" and any(is_dmarc(t) for t in a.records)):
            add(Finding("DMARC-EXT-UNAUTH", "medium",
                        f"Reports to {dest} are not authorized by that domain",
                        f"{uri.strip()} -> {auth}: no v=DMARC1 record", "RFC 7489 §7.1",
                        f"Ask the report receiver to publish {auth} TXT \"v=DMARC1\", "
                        "or send reports to an address in your own domain.", subject=dest))

    strict = [k for k in ("adkim", "aspf") if seen.get(k) == "s"]
    if strict:
        add(Finding("DMARC-STRICT", "info", f"Strict alignment: {', '.join(strict)}=s",
                    recs[0], "RFC 7489 §3.1, §6.3",
                    "Not an error. Strict mode fails mail whose DKIM d= or SPF domain is a "
                    "subdomain of the From domain; check the rua reports before keeping it."))
    return res

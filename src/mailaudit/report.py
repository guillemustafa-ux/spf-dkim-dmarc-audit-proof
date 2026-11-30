"""Markdown report for one audit run."""
from __future__ import annotations

from .audit import Run
from .findings import SEVERITIES

SCOPE_NOTE = ("> Authentication is one input to inbox filtering. Sender reputation, content and "
              "recipient engagement also count; this report checks DNS records only and does not "
              "measure or promise inbox placement.")


def _code(text) -> str:
    return "`" + str(text).replace("`", "'") + "`" if text not in (None, "") else "none"


def dmarc_unreadable(run: Run) -> bool:
    """The DMARC record itself could not be read (not a §7.1 authorization lookup)."""
    return any(f.id == "DMARC-DNS-ERROR" and not f.subject for f in run.findings)


def observed_rows(run: Run) -> list[tuple[str, str]]:
    o = run.observations
    unknown = "unknown (DNS error)"
    dmarc_unread = dmarc_unreadable(run)
    rows = [
        ("SPF record", _code(o.get("spf_record"))),
        ("SPF DNS lookups", f"{o.get('spf_lookups', 0)} of 10"),
        ("SPF void lookups", f"{o.get('spf_void_lookups', 0)} of 2"),
        ("DMARC record", unknown if dmarc_unread else _code(o.get("dmarc_record"))),
        ("DMARC policy", unknown if dmarc_unread else (
            f"p={o.get('dmarc_policy')}, pct={o.get('dmarc_pct')}" if o.get("dmarc_record") else "none")),
    ]
    for sel, k in sorted((o.get("dkim_keys") or {}).items()):
        desc = f"{k['type']} {k['bits']} bits" if k.get("bits") else (k.get("type") or "no usable key")
        rows.append((f"DKIM selector {sel}", desc))
    return rows


def render_report(run: Run) -> str:
    counts = {s: sum(1 for f in run.findings if f.severity == s) for s in SEVERITIES}
    stats = " ".join(f"{s}={counts[s]}" for s in SEVERITIES)
    lines = [
        f"# Email authentication audit: {run.domain}",
        "",
        f"Date: {run.date} · DKIM selectors checked: {', '.join(run.selectors) or 'none'} · "
        "Source: DNS, read-only",
        "",
        SCOPE_NOTE,
        "",
        f"<!-- audit-stats domain={run.domain} findings={len(run.findings)} {stats} -->",
        "",
        "**" + " · ".join(f"{counts[s]} {s}" for s in SEVERITIES) + "**",
        "",
        "## Observed",
        "",
        "| Check | Observed |",
        "|---|---|",
    ]
    lines += [f"| {a} | {b} |" for a, b in observed_rows(run)]
    lines += ["", "## Findings", ""]
    if not run.findings:
        lines.append("No findings.")
    for i, f in enumerate(run.findings, 1):
        subject = f" ({f.subject})" if f.subject else ""
        lines += [
            f"### {i}. [{f.severity}] {f.id}{subject}: {f.title}",
            "",
            f"- **Evidence:** {_code(f.evidence)}",
            f"- **Reference:** {f.ref}",
            f"- **Fix:** {f.fix}",
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"

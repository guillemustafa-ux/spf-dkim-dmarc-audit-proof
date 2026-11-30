"""Before/after comparison of two runs of the same domain (one page)."""
from __future__ import annotations

from dataclasses import dataclass

from .audit import Run
from .findings import Finding, sort_findings
from .report import SCOPE_NOTE, observed_rows


@dataclass
class Comparison:
    before: Run
    after: Run
    closed: list[Finding]
    still_open: list[Finding]
    new: list[Finding]


def compare(before: Run, after: Run) -> Comparison:
    if before.domain != after.domain:
        raise ValueError(f"different domains: {before.domain} vs {after.domain}")
    b = {f.key: f for f in before.findings}
    a = {f.key: f for f in after.findings}
    return Comparison(
        before, after,
        sort_findings([f for k, f in b.items() if k not in a]),
        sort_findings([a[k] for k in b if k in a]),
        sort_findings([f for k, f in a.items() if k not in b]),
    )


def render_compare(c: Comparison) -> str:
    n = len(c.before.findings)
    lines = [
        f"# Before/after: {c.after.domain}",
        "",
        f"Before: {c.before.date} ({n} findings) · After: {c.after.date} "
        f"({len(c.after.findings)} findings)",
        "",
        SCOPE_NOTE,
        "",
        f"<!-- compare-stats domain={c.after.domain} before={n} closed={len(c.closed)} "
        f"open={len(c.still_open)} new={len(c.new)} -->",
        "",
        f"**{len(c.closed)} of {n} findings closed**, {len(c.still_open)} still open, "
        f"{len(c.new)} new.",
        "",
        "| Status | Severity | Finding |",
        "|---|---|---|",
    ]
    for label, group in (("Closed", c.closed), ("Still open", c.still_open), ("New", c.new)):
        for f in group:
            subject = f" ({f.subject})" if f.subject else ""
            lines.append(f"| {label} | {f.severity} | {f.id}{subject}: {f.title} |")
    before_rows = dict(observed_rows(c.before))
    lines += ["", "| Check | Before | After |", "|---|---|---|"]
    for check, after_val in observed_rows(c.after):
        lines.append(f"| {check} | {before_rows.get(check, 'n/a')} | {after_val} |")
    return "\n".join(lines) + "\n"

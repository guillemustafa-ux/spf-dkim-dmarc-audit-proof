"""Staged path to p=reject: none -> quarantine with pct -> reject.

The plan starts from the domain's current DMARC state. Before every step it
says what to check in the aggregate (rua) reports; when reports are given, a
step is put on hold while any source still fails DMARC.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .audit import Run
from .report import dmarc_unreadable

_BLOCKING = {"SPF-MISSING", "SPF-MULTIPLE", "SPF-PASS-ALL", "SPF-LOOKUP-LIMIT", "SPF-MX-LIMIT",
             "SPF-TARGET-NONE", "SPF-SYNTAX", "SPF-VOID-LIMIT", "DKIM-MISSING", "DKIM-WEAK-KEY",
             "DKIM-MALFORMED"}

RUA_CHECK = ("In the aggregate reports since the last change: every source you recognize passes "
             "DKIM or SPF *aligned* with the From domain; every source failing DMARC is either "
             "fixed or confirmed as not yours. Wait at least one full reporting interval "
             "(ri= defaults to 86400 seconds, RFC 7489 §6.3) after each change.")


@dataclass
class Stage:
    title: str
    record: str
    note: str
    status: str = "next"  # done | open | current | next


@dataclass
class Plan:
    domain: str
    stages: list[Stage]
    blocking: list[str] = field(default_factory=list)
    hold: bool = False
    hold_lines: list[str] = field(default_factory=list)
    missing_rua: bool = False
    unreadable: bool = False
    invalid_pct: bool = False


def _pct(run: Run) -> int | None:
    """pct= as a number (default 100), or None when it is not an integer from 0 to 100."""
    raw = str(run.observations.get("dmarc_pct", "100"))
    return int(raw) if raw.isascii() and raw.isdigit() and int(raw) <= 100 else None


def _position(run: Run, blocking: list[str]) -> int:
    """Index of the current stage: the one the domain is in, or the first one to do.

    Taken from the published policy only, so the plan never points back to a weaker record.
    """
    o = run.observations
    p = o.get("dmarc_policy")
    if p == "reject":
        return 4
    if p == "quarantine":
        pct = _pct(run)
        return 3 if pct == 100 else 2  # an invalid pct never counts as "quarantine all"
    return 0 if blocking else 1


def build_plan(run: Run, rua_summary=None) -> Plan:
    d = run.domain
    rua_addr = f"mailto:dmarc@{d}"
    blocking = sorted({f.key for f in run.findings if f.id in _BLOCKING})
    stages = [
        Stage("Fix SPF and DKIM for every sender", "(no DMARC change)",
              "Every service that sends as this domain signs with DKIM d= in this domain or sends "
              "from an SPF-aligned return path. Re-run the audit until no SPF/DKIM blocker is left."),
        Stage("Monitor", f"v=DMARC1; p=none; rua={rua_addr}",
              "Collect reports; with p=none the domain owner \"requests no specific action be "
              "taken regarding delivery of messages\" (RFC 7489 §6.3). "
              + RUA_CHECK),
        Stage("Quarantine a sample", f"v=DMARC1; p=quarantine; pct=25; rua={rua_addr}",
              "The policy applies to 25% of failing mail; the rest gets the receiver's normal "
              "classification (RFC 7489 §6.6.4). "
              + RUA_CHECK),
        Stage("Quarantine all", f"v=DMARC1; p=quarantine; rua={rua_addr}",
              "The policy asks receivers to quarantine all mail that fails DMARC (RFC 7489 "
              "§6.6.4); final disposition is the receiver's local policy (§6.7). " + RUA_CHECK),
        Stage("Reject", f"v=DMARC1; p=reject; rua={rua_addr}",
              "The policy asks receivers to reject mail that fails DMARC (RFC 7489 §6.6.4; "
              "§6.7). Keep reading the reports: a sender added later without aligned DKIM or "
              "aligned SPF fails DMARC from its first message."),
    ]
    pos = _position(run, blocking)
    for i, s in enumerate(stages):
        s.status = "done" if i < pos else ("current" if i == pos else "next")
    if blocking and pos > 0:
        stages[0].status = "open"  # the policy is ahead of the fixes: never call them done
    unreadable = dmarc_unreadable(run)
    if unreadable:  # the current policy is unknown, so no stage can be called current or done
        for s in stages:
            s.status = "next"
    plan = Plan(d, stages, blocking)
    plan.unreadable = unreadable
    plan.missing_rua = any(f.id == "DMARC-NO-RUA" for f in run.findings)
    plan.invalid_pct = bool(run.observations.get("dmarc_record")) and _pct(run) is None
    if rua_summary is not None and rua_summary.failing:
        plan.hold = True
        failing = sum(r.failing for r in rua_summary.failing)
        plan.hold_lines = [f"{r.source_ip} ({r.header_from}): {r.failing} of {r.total} messages fail"
                           for r in rua_summary.failing[:10]]
        plan.hold_lines.insert(0, f"{failing} of {rua_summary.messages} messages in the reports "
                                  "fail DMARC.")
    return plan


def render_plan(plan: Plan) -> str:
    lines = [f"# Staged plan to p=reject: {plan.domain}", ""]
    if plan.unreadable:
        lines += ["**Re-run the audit first:** the DMARC record could not be read (DNS error), "
                  "so the current stage is unknown.", ""]
    if plan.blocking:
        lines += ["Blockers to fix before tightening the policy (from the audit): "
                  + ", ".join(plan.blocking), ""]
    if plan.invalid_pct:
        lines += ["Fix pct= first: it is not an integer from 0 to 100 (RFC 7489 §6.3). Use "
                  "pct=<0-100> or remove it (default 100).", ""]
    if plan.missing_rua:
        lines += ["Add rua= to the current record first: without aggregate reports there is "
                  "nothing to check before the next step. Keep the current p= while you do.", ""]
    if plan.hold:
        lines += ["**Hold: do not tighten the policy yet.** Sources failing DMARC in the reports:", ""]
        lines += [f"- {h}" for h in plan.hold_lines] + [""]
    for i, s in enumerate(plan.stages, 1):
        mark = {"done": "done", "open": "blockers open", "current": "current step",
                "next": "next"}[s.status]
        lines += [f"## {i}. {s.title} ({mark})", "", f"Record: `{s.record}`", "", s.note, ""]
    return "\n".join(lines).rstrip() + "\n"

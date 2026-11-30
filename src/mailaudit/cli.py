"""Command line: audit, compare, plan, headers, rua."""
from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from .audit import Run, audit
from .compare import compare, render_compare
from .plan import build_plan, render_plan
from .report import render_report


def _emit(text: str, path: str | None) -> None:
    if path:
        Path(path).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)


def _resolver(zone_file: str | None):
    from .resolver import DnsPythonResolver, FakeResolver

    return FakeResolver.from_file(zone_file) if zone_file else DnsPythonResolver()


def cmd_audit(a) -> int:
    run = audit(a.domain, _resolver(a.zone_file), a.selector or [],
                a.date or dt.datetime.now(dt.timezone.utc).date().isoformat())
    if a.json:
        Path(a.json).write_text(run.to_json() + "\n", encoding="utf-8", newline="\n")
    _emit(render_report(run), a.md)
    return 1 if any(f.severity in ("critical", "high") for f in run.findings) else 0


def cmd_compare(a) -> int:
    _emit(render_compare(compare(Run.load(a.before), Run.load(a.after))), a.md)
    return 0


def cmd_plan(a) -> int:
    summary = None
    if a.rua:
        from .rua import read_reports

        summary = read_reports(a.rua)
    _emit(render_plan(build_plan(Run.load(a.run), summary)), a.md)
    return 0


def cmd_headers(a) -> int:
    from .headers import analyze, render_markdown

    raw = Path(a.file).read_text(encoding="utf-8", errors="replace")
    _emit(render_markdown(analyze(raw, a.authserv_id, a.adkim, a.aspf)), a.md)
    return 0


def cmd_rua(a) -> int:
    from .rua import read_reports, render_markdown

    _emit(render_markdown(read_reports(a.files)), a.md)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mailaudit", description="SPF/DKIM/DMARC audit (read-only DNS).")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("audit", help="audit one domain and write a Markdown report")
    s.add_argument("domain")
    s.add_argument("-s", "--selector", action="append", help="DKIM selector to check (repeatable)")
    s.add_argument("--zone-file", help="answer DNS from a JSON zone file instead of the network")
    s.add_argument("--date", help="date printed in the report (default: today, UTC)")
    s.add_argument("--json", help="also write the run as JSON (input for compare and plan)")
    s.add_argument("--md", help="write the report here instead of stdout")
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser("compare", help="one-page before/after report from two JSON runs")
    s.add_argument("before")
    s.add_argument("after")
    s.add_argument("--md")
    s.set_defaults(func=cmd_compare)

    s = sub.add_parser("plan", help="staged plan to p=reject from a JSON run")
    s.add_argument("run")
    s.add_argument("--rua", nargs="+", help="DMARC aggregate reports (.xml, .gz, .zip)")
    s.add_argument("--md")
    s.set_defaults(func=cmd_plan)

    s = sub.add_parser("headers", help="explain the authentication results of a received message")
    s.add_argument("file", help=".eml file or a file with the message headers")
    s.add_argument("--authserv-id", help="trust only Authentication-Results from this receiver")
    s.add_argument("--adkim", choices=("r", "s"), default="r")
    s.add_argument("--aspf", choices=("r", "s"), default="r")
    s.add_argument("--md")
    s.set_defaults(func=cmd_headers)

    s = sub.add_parser("rua", help="summarize DMARC aggregate reports")
    s.add_argument("files", nargs="+")
    s.add_argument("--md")
    s.set_defaults(func=cmd_rua)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

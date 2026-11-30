"""DMARC aggregate report reader (S13, RFC 7489 §7.2 and Appendix C).

Reports are untrusted input: decompressed size is capped per file, and XML
is parsed only with expat >= 2.4.1 (entity amplification limits). External
entities are never resolved: ElementTree registers no handler for them.
"""
from __future__ import annotations

import gzip
import ipaddress
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from xml.etree import ElementTree as ET

import pyexpat

MAX_DECOMPRESSED_BYTES = 50 * 1024 * 1024
_CHUNK = 1024 * 1024
_MIN_EXPAT = (2, 4, 1)
_POLICY_TAGS = ("domain", "adkim", "aspf", "p", "sp", "pct", "fo")


class RuaError(ValueError):
    """An aggregate report that cannot be read safely or correctly."""


@dataclass
class SourceRow:
    source_ip: str
    header_from: str
    total: int = 0
    failing: int = 0  # policy_evaluated dkim != pass AND spf != pass
    dkim_only: int = 0
    spf_only: int = 0
    both: int = 0


@dataclass
class RuaSummary:
    reports: int = 0
    messages: int = 0
    domains: set[str] = field(default_factory=set)
    policy: list[dict] = field(default_factory=list)
    sources: list[SourceRow] = field(default_factory=list)

    @property
    def failing(self) -> list[SourceRow]:
        return [r for r in self.sources if r.failing > 0]


def _ip_key(ip: str):
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a), ip)
    except ValueError:
        return (99, 0, ip)


def _order(row: SourceRow):
    return (-row.failing, _ip_key(row.source_ip), row.header_from)


def _read_capped(stream, name: str, budget: list[int]) -> bytes:
    chunks = []
    while chunk := stream.read(_CHUNK):
        budget[0] -= len(chunk)
        if budget[0] < 0:
            raise RuaError(f"{name}: more than {MAX_DECOMPRESSED_BYTES // (1024 * 1024)} MB "
                           "once decompressed; refused as untrusted input")
        chunks.append(chunk)
    return b"".join(chunks)


def _documents(path: Path) -> list[bytes]:
    budget = [MAX_DECOMPRESSED_BYTES]
    suffix = path.suffix.lower()
    try:
        if suffix == ".gz":
            with gzip.open(path, "rb") as f:
                return [_read_capped(f, path.name, budget)]
        if suffix == ".zip":
            with zipfile.ZipFile(path) as z:
                names = [i for i in z.infolist() if i.filename.lower().endswith(".xml") and not i.is_dir()]
                if not names:
                    raise RuaError(f"{path.name}: no .xml report inside the zip")
                docs = []
                for info in names:
                    with z.open(info) as f:
                        docs.append(_read_capped(f, f"{path.name}:{info.filename}", budget))
                return docs
        with open(path, "rb") as f:
            return [_read_capped(f, path.name, budget)]
    except (OSError, EOFError, zipfile.BadZipFile) as e:
        raise RuaError(f"{path.name}: cannot be read ({e})") from e


def _check_expat() -> None:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", pyexpat.EXPAT_VERSION)
    if not m or tuple(int(x) for x in m.groups()) < _MIN_EXPAT:
        raise RuaError(f"XML parser {pyexpat.EXPAT_VERSION} is older than expat 2.4.1; "
                       "refusing to parse untrusted reports")


def _parse(data: bytes, name: str) -> ET.Element:
    _check_expat()
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        raise RuaError(f"{name}: not a well-formed report ({e})") from e
    for el in root.iter():
        el.tag = el.tag.rsplit("}", 1)[-1]  # DMARCbis reports carry a namespace
    if root.tag != "feedback":
        raise RuaError(f"{name}: root element is <{root.tag}>, expected <feedback>")
    return root


def _text(el: ET.Element, path: str) -> str:
    return (el.findtext(path) or "").strip().lower()


def read_reports(paths: list[str | Path]) -> RuaSummary:
    summary = RuaSummary()
    rows: dict[tuple[str, str], SourceRow] = {}
    for p in paths:
        path = Path(p)
        for data in _documents(path):
            root = _parse(data, path.name)
            summary.reports += 1
            pub = root.find("policy_published")
            if pub is not None:
                pol = {t: _text(pub, t) for t in _POLICY_TAGS if pub.find(t) is not None}
                if pol not in summary.policy:
                    summary.policy.append(pol)
            for rec in root.iter("record"):
                ip = (rec.findtext("row/source_ip") or "").strip()
                header_from = _text(rec, "identifiers/header_from")
                try:
                    count = int((rec.findtext("row/count") or "").strip())
                except ValueError as e:
                    raise RuaError(f"{path.name}: record for {ip or '?'} has no valid <count>") from e
                if count < 0:
                    raise RuaError(f"{path.name}: record for {ip or '?'} has a negative <count>")
                dkim = _text(rec, "row/policy_evaluated/dkim") == "pass"
                spf = _text(rec, "row/policy_evaluated/spf") == "pass"
                row = rows.setdefault((ip, header_from), SourceRow(ip, header_from))
                row.total += count
                if dkim and spf:
                    row.both += count
                elif dkim:
                    row.dkim_only += count
                elif spf:
                    row.spf_only += count
                else:
                    row.failing += count
                summary.messages += count
                if header_from:
                    summary.domains.add(header_from)
    summary.sources = sorted(rows.values(), key=_order)
    return summary


def render_markdown(s: RuaSummary) -> str:
    failing = sum(r.failing for r in s.sources)
    lines = ["# DMARC aggregate reports", "",
             f"- Reports read: {s.reports}",
             f"- Messages: {s.messages}, of which {failing} failed DMARC (neither DKIM nor SPF passed aligned)"]
    for pol in s.policy:
        lines.append("- Policy published: " + "; ".join(f"{k}={v}" for k, v in pol.items()))
    for domain in sorted(s.domains | {r.header_from for r in s.sources}):
        lines += ["", f"## {domain or '(no header_from)'}", "",
                  "| Source IP | Messages | DMARC fail | DKIM only | SPF only | Both |",
                  "|---|---:|---:|---:|---:|---:|"]
        for r in (r for r in s.sources if r.header_from == domain):
            lines.append(f"| {r.source_ip} | {r.total} | {r.failing} | {r.dkim_only} | {r.spf_only} | {r.both} |")
    lines += ["",
              "A source that passes on DKIM only usually survives forwarding, while one that passes "
              "on SPF only usually does not: forwarding changes the sending IP, and an unmodified "
              "message keeps its DKIM signature. This is general DMARC behavior, not a statement "
              "about any specific mailbox provider.", ""]
    return "\n".join(lines)

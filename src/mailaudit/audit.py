"""One audit run of one domain; serializable for before/after comparison."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .dkim import check_selector
from .dmarc import check_dmarc
from .findings import Finding, sort_findings
from .mtasts import check_mtasts
from .orgdomain import normalize
from .resolver import Resolver
from .spf import check_spf


@dataclass
class Run:
    domain: str
    date: str
    selectors: list[str]
    findings: list[Finding]
    observations: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps({
            "domain": self.domain, "date": self.date, "selectors": self.selectors,
            "observations": self.observations,
            "findings": [f.to_dict() for f in self.findings],
        }, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Run":
        d = json.loads(text)
        return cls(d["domain"], d["date"], d["selectors"],
                   [Finding.from_dict(f) for f in d["findings"]], d.get("observations", {}))

    @classmethod
    def load(cls, path: str | Path) -> "Run":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


def audit(domain: str, resolver: Resolver, selectors: list[str], date: str) -> Run:
    domain = normalize(domain)
    findings: list[Finding] = []
    spf = check_spf(domain, resolver)
    findings += spf.findings
    dm = check_dmarc(domain, resolver)
    findings += dm.findings
    keys = {}
    for s in selectors:
        r = check_selector(domain, s, resolver)
        findings += r.findings
        keys[s] = {"type": r.key_type, "bits": r.bits}
    findings += check_mtasts(domain, resolver)
    obs = {**spf.observations(), **dm.observations(), "dkim_keys": keys}
    return Run(domain, date, list(selectors), sort_findings(findings), obs)

"""Finding model shared by every check."""
from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {name: i for i, name in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Finding:
    id: str            # stable identifier, e.g. "SPF-LOOKUP-LIMIT"
    severity: str      # one of SEVERITIES
    title: str         # one line, what is wrong
    evidence: str      # what was observed (record text, counts)
    ref: str           # standard and section, e.g. "RFC 7208 §4.6.4"
    fix: str           # proposed fix
    subject: str = ""  # disambiguates repeated IDs (a DKIM selector, an include target)

    def __post_init__(self) -> None:
        if self.severity not in RANK:
            raise ValueError(f"unknown severity {self.severity!r}")

    @property
    def key(self) -> str:
        return f"{self.id}:{self.subject}" if self.subject else self.id

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        return cls(**data)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (RANK[f.severity], f.id, f.subject))

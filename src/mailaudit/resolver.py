"""DNS access behind one small interface, so every check runs offline in tests.

Only read queries are made (TXT, A, AAAA, MX). Each answer distinguishes a
positive answer, a name that does not exist (NXDOMAIN) and a name that exists
with no records of that type (NODATA): RFC 7208 §4.6.4 counts the last two as
"void lookups".
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

OK, NXDOMAIN, NODATA, ERROR = "ok", "nxdomain", "nodata", "error"


@dataclass(frozen=True)
class Answer:
    status: str
    records: tuple[str, ...] = ()

    @property
    def void(self) -> bool:
        return self.status in (NXDOMAIN, NODATA)


class Resolver(Protocol):
    def query(self, name: str, rtype: str) -> Answer: ...


@dataclass
class FakeResolver:
    """Zone data as {name: {rtype: [values]}}; counts every query it answers.

    TXT values are the record text after joining character-strings. MX values are
    "<preference> <host>".
    """

    zone: dict[str, dict[str, list[str]]]
    queries: list[tuple[str, str]] = field(default_factory=list)
    failing: frozenset[str] = frozenset()  # names that answer with a DNS error (timeout)

    @classmethod
    def from_file(cls, path: str | Path) -> "FakeResolver":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def query(self, name: str, rtype: str) -> Answer:
        name = name.rstrip(".").lower()
        self.queries.append((name, rtype))
        if name in self.failing:
            return Answer(ERROR, ("LifetimeTimeout",))
        node = self.zone.get(name)
        if node is None:
            # A name exists if it has records or if a longer name sits below it.
            if any(n.endswith("." + name) for n in self.zone):
                return Answer(NODATA)
            return Answer(NXDOMAIN)
        values = node.get(rtype, [])
        return Answer(OK, tuple(values)) if values else Answer(NODATA)


class DnsPythonResolver:
    """Live, read-only DNS through dnspython."""

    def __init__(self, timeout: float = 5.0) -> None:
        import dns.resolver

        self._r = dns.resolver.Resolver()
        self._r.lifetime = timeout

    def query(self, name: str, rtype: str) -> Answer:
        import dns.exception
        import dns.resolver

        try:
            ans = self._r.resolve(name, rtype)
        except dns.resolver.NXDOMAIN:
            return Answer(NXDOMAIN)
        except dns.resolver.NoAnswer:
            return Answer(NODATA)
        except dns.exception.DNSException as exc:
            return Answer(ERROR, (type(exc).__name__,))
        out = []
        for rr in ans:
            if rtype == "TXT":
                out.append(b"".join(rr.strings).decode("utf-8", "replace"))
            elif rtype == "MX":
                out.append(f"{rr.preference} {str(rr.exchange).rstrip('.')}")
            else:
                out.append(rr.to_text())
        return Answer(OK, tuple(out))

"""Organizational domain and identifier alignment (RFC 7489 §3.2, §3.1)."""
from __future__ import annotations

from functools import lru_cache

from publicsuffixlist import PublicSuffixList


@lru_cache(maxsize=1)
def _psl() -> PublicSuffixList:
    return PublicSuffixList()


def normalize(domain: str) -> str:
    return domain.strip().rstrip(".").lower()


def organizational_domain(domain: str) -> str:
    """Registrable domain per the Public Suffix List (bundled copy, offline).

    A name that is itself a public suffix has no organizational domain of its
    own; it is returned unchanged.
    """
    d = normalize(domain)
    return _psl().privatesuffix(d) or d


def aligned(identifier: str, from_domain: str, mode: str = "r") -> bool:
    """True when an authenticated identifier aligns with the From domain.

    mode "s" (strict): exact match. mode "r" (relaxed): same organizational domain.
    """
    a, b = normalize(identifier), normalize(from_domain)
    if not a or not b:
        return False
    if mode == "s":
        return a == b
    return organizational_domain(a) == organizational_domain(b)

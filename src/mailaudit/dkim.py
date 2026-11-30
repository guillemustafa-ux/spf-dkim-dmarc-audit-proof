"""DKIM public key record audit per selector (RFC 6376 §3.6; key size RFC 8301)."""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .findings import Finding
from .resolver import ERROR, Resolver

MIN_BITS = 1024        # RFC 8301 §3.2: below this, verifiers MUST NOT treat the signature as valid
RECOMMENDED_BITS = 2048


class TagListError(ValueError):
    pass


def parse_tag_list(record: str) -> dict[str, str]:
    """RFC 6376 §3.2 tag-list; a repeated tag invalidates the whole list."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if not part.strip():
            continue
        k, sep, v = part.partition("=")
        k = k.strip()
        if not sep or not k:
            raise TagListError(f"not a tag=value pair: {part.strip()!r}")
        if k in tags:
            raise TagListError(f"tag {k!r} appears twice")
        tags[k] = "".join(v.split())
    return tags


def rsa_bits(der: bytes) -> int:
    """Modulus size of an RSA key given as SubjectPublicKeyInfo or bare RSAPublicKey DER.

    load_der_public_key reads both forms; the test control dkim-ed25519-and-pkcs1 pins that.
    """
    key = serialization.load_der_public_key(der)
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("not an RSA key")
    return key.key_size


@dataclass
class DkimResult:
    selector: str
    record: str | None = None
    key_type: str | None = None
    bits: int | None = None
    findings: list[Finding] = field(default_factory=list)


def check_selector(domain: str, selector: str, resolver: Resolver) -> DkimResult:
    name = f"{selector}._domainkey.{domain}"
    res = DkimResult(selector)

    def add(fid, sev, title, evidence, ref, fix):
        res.findings.append(Finding(fid, sev, title, evidence, ref, fix, subject=selector))

    ans = resolver.query(name, "TXT")
    if ans.status == ERROR:
        add("DKIM-DNS-ERROR", "medium", f"DNS error reading selector {selector}",
            f"{name}: {', '.join(ans.records)}", "RFC 6376 §6.1.2",
            "Re-run; a timeout is not the same as a missing key.")
        return res
    if ans.status == "ok" and len(ans.records) > 1:
        add("DKIM-MULTIPLE", "medium", f"{len(ans.records)} TXT records at one selector",
            f"{name}: " + " | ".join(r[:60] for r in ans.records), "RFC 6376 §3.6.2.2, §6.1.2",
            "Keep exactly one key record per selector: with several, the RFC calls the result "
            "undefined and verifiers may pick any of them.")
        return res
    if ans.status != "ok" or not ans.records:
        add("DKIM-MISSING", "high", f"No DKIM key at selector {selector}",
            f"{name}: {ans.status}", "RFC 6376 §3.6.2.2",
            "Publish the key the sending service gives you for this selector, or remove the "
            "selector from the audit if it is no longer used.")
        return res
    res.record = ans.records[0]
    try:
        tags = parse_tag_list(res.record)
    except TagListError as exc:
        add("DKIM-MALFORMED", "high", "Key record is not a valid tag list", f"{name}: {exc}",
            "RFC 6376 §3.2", "Republish the record exactly as the sending service provides it.")
        return res
    if "v" in tags and (next(iter(tags)) != "v" or tags["v"] != "DKIM1"):
        add("DKIM-MALFORMED", "high", "v= must be the first tag and equal DKIM1", f"{name}: {res.record}",
            "RFC 6376 §3.6.1", "Start the record with v=DKIM1 or drop the v= tag.")
        return res
    if "p" not in tags:
        add("DKIM-MALFORMED", "high", "Key record has no p= tag", f"{name}: {res.record}",
            "RFC 6376 §3.6.1", "Republish the record with its p= public key.")
        return res
    if tags["p"] == "":
        add("DKIM-REVOKED", "medium", f"Key at selector {selector} is revoked (empty p=)",
            f"{name}: {res.record}", "RFC 6376 §3.6.1",
            "Fine if the selector was retired on purpose; if mail is still signed with it, "
            "those signatures fail. Point the sender at a live selector.")
        return res
    res.key_type = tags.get("k", "rsa")
    try:
        raw = base64.b64decode(tags["p"], validate=True)
    except (binascii.Error, ValueError):
        add("DKIM-MALFORMED", "high", "p= is not valid base64", f"{name}: p={tags['p'][:40]}...",
            "RFC 6376 §3.6.1", "Republish the key; a copy-paste break is the usual cause.")
        return res
    if res.key_type == "ed25519":
        if len(raw) != 32:
            add("DKIM-MALFORMED", "high", "ed25519 key is not 32 bytes", f"{name}: {len(raw)} bytes",
                "RFC 8463 §4.2", "Republish the ed25519 key.")
        return res
    if res.key_type != "rsa":
        add("DKIM-MALFORMED", "high", f"Unsupported key type k={res.key_type}", f"{name}: {res.record}",
            "RFC 6376 §3.6.1", "Use k=rsa (or k=ed25519 alongside an RSA key).")
        return res
    try:
        res.bits = rsa_bits(raw)
    except ValueError:
        add("DKIM-MALFORMED", "high", "p= does not decode to an RSA public key",
            f"{name}: {len(raw)} bytes of key data", "RFC 6376 §3.6.1",
            "Republish the key exactly as the sending service provides it.")
        return res
    if res.bits < MIN_BITS:
        add("DKIM-WEAK-KEY", "critical", f"{res.bits}-bit RSA key: signatures are not valid",
            f"{name}: {res.bits} bits", "RFC 8301 §3.2",
            f"Rotate to a {RECOMMENDED_BITS}-bit key on a new selector, then retire this one.")
    elif res.bits < RECOMMENDED_BITS:
        add("DKIM-1024", "medium", f"{res.bits}-bit RSA key: allowed, below the recommended 2048",
            f"{name}: {res.bits} bits", "RFC 8301 §3.2",
            f"Rotate to a {RECOMMENDED_BITS}-bit key on a new selector when the sender supports it.")
    return res

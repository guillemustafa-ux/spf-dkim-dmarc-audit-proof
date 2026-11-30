"""Planted-error matrix: fictitious domains under the reserved .example TLD.

Every case starts from a clean baseline (which produces no finding at all) and
plants one error. The test asserts the audit returns exactly the expected IDs.
RSA keys are built from fixed moduli (only the size is read), so fixtures are
deterministic and no private key exists anywhere.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa


def rsa_key_b64(bits: int, pkcs1: bool = False) -> str:
    n = (1 << (bits - 1)) | (1 << (bits // 2)) | 1  # odd, exactly `bits` long
    key = rsa.RSAPublicNumbers(65537, n).public_key()
    fmt = serialization.PublicFormat.PKCS1 if pkcs1 else serialization.PublicFormat.SubjectPublicKeyInfo
    return base64.b64encode(key.public_bytes(serialization.Encoding.DER, fmt)).decode()


def ed25519_key_b64() -> str:
    key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key()
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


KEY_2048 = rsa_key_b64(2048)

# Shared third-party names used by several cases.
SHARED = {
    "_spf.esp.example": {"TXT": ["v=spf1 ip4:198.51.100.0/24 -all"]},
    "sloppy-esp.example": {"TXT": ["v=spf1 ip4:203.0.113.0/24 +all"]},
    "acme-reports.example._report._dmarc.reports-vendor.example": {"TXT": ["v=DMARC1"]},
}
for _i in range(11):
    SHARED[f"inc{_i}.esp.example"] = {"TXT": [f"v=spf1 ip4:198.51.100.{_i} -all"]}


def baseline(d: str) -> dict:
    return {
        d: {"TXT": ["v=spf1 include:_spf.esp.example -all"]},
        f"_dmarc.{d}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:dmarc@{d}"]},
        f"s1._domainkey.{d}": {"TXT": [f"v=DKIM1; k=rsa; p={KEY_2048}"]},
        f"_mta-sts.{d}": {"TXT": ["v=STSv1; id=20261130"]},
        f"_smtp._tls.{d}": {"TXT": [f"v=TLSRPTv1; rua=mailto:tls@{d}"]},
    }


@dataclass
class Case:
    name: str
    expect: set[str]
    plant: dict = field(default_factory=dict)  # name -> {rtype: values}; {} removes a name
    selectors: tuple[str, ...] = ("s1",)

    @property
    def domain(self) -> str:
        return f"{self.name}.example"

    def zone(self) -> dict:
        d = self.domain
        z = {**SHARED, **baseline(d)}
        for name, rr in self.plant.items():
            name = name.replace("{d}", d)
            if rr:
                z[name] = {t: [v.replace("{d}", d) for v in vals] for t, vals in rr.items()}
            else:
                z.pop(name, None)
        return z


def spf(rec: str | list[str]) -> dict:
    return {"{d}": {"TXT": rec if isinstance(rec, list) else [rec]}}


def dmarc(rec: str | list[str]) -> dict:
    return {"_dmarc.{d}": {"TXT": rec if isinstance(rec, list) else [rec]}}


def dkim(rec: str, sel: str = "s1") -> dict:
    return {f"{sel}._domainkey.{{d}}": {"TXT": [rec]}}


ELEVEN = " ".join(f"include:inc{i}.esp.example" for i in range(11))
TEN = " ".join(f"include:inc{i}.esp.example" for i in range(10))
MX11 = {"{d}": {"TXT": ["v=spf1 mx -all"], "MX": [f"{10 + i} mx{i}.{{d}}" for i in range(11)]}}

PLANTED = [
    # SPF
    Case("spf-missing", {"SPF-MISSING"}, {"{d}": {"MX": ["10 mx.{d}"]}}),
    Case("spf-multiple", {"SPF-MULTIPLE"}, spf(["v=spf1 include:_spf.esp.example -all", "v=spf1 -all"])),
    Case("spf-pass-all", {"SPF-PASS-ALL"}, spf("v=spf1 include:_spf.esp.example +all")),
    Case("spf-neutral-all", {"SPF-NEUTRAL-ALL"}, spf("v=spf1 include:_spf.esp.example ?all")),
    Case("spf-softfail-all", {"SPF-SOFTFAIL-ALL"}, spf("v=spf1 include:_spf.esp.example ~all")),
    Case("spf-no-all", {"SPF-NO-ALL"}, spf("v=spf1 include:_spf.esp.example")),
    Case("spf-lookup-limit", {"SPF-LOOKUP-LIMIT"}, spf(f"v=spf1 {ELEVEN} -all")),
    Case("spf-mx-limit", {"SPF-MX-LIMIT"}, MX11),
    Case("spf-void-limit", {"SPF-VOID-LIMIT"},
         spf("v=spf1 a:old1.{d} a:old2.{d} a:old3.{d} include:_spf.esp.example -all")),
    Case("spf-include-broken", {"SPF-TARGET-NONE"},
         spf("v=spf1 include:_spf.esp.example include:retired-esp.example -all")),
    Case("spf-ptr", {"SPF-PTR"}, spf("v=spf1 ptr include:_spf.esp.example -all")),
    Case("spf-include-pass-all", {"SPF-PASS-ALL"},
         spf("v=spf1 include:_spf.esp.example include:sloppy-esp.example -all")),
    Case("spf-syntax", {"SPF-SYNTAX"}, spf("v=spf1 include:_spf.esp.example ip:192.0.2.1 -all")),
    # DMARC
    Case("dmarc-missing", {"DMARC-MISSING"}, {"_dmarc.{d}": {}}),
    Case("dmarc-multiple", {"DMARC-MULTIPLE"},
         dmarc(["v=DMARC1; p=reject; rua=mailto:dmarc@{d}", "v=DMARC1; p=none"])),
    Case("dmarc-v-not-first", {"DMARC-INVALID"}, dmarc("p=reject; v=DMARC1; rua=mailto:dmarc@{d}")),
    Case("dmarc-invalid-p", {"DMARC-INVALID"}, dmarc("v=DMARC1; p=monitor; rua=mailto:dmarc@{d}")),
    Case("dmarc-p-none", {"DMARC-P-NONE"}, dmarc("v=DMARC1; p=none; rua=mailto:dmarc@{d}")),
    Case("dmarc-quarantine-pct", {"DMARC-P-QUARANTINE", "DMARC-PCT"},
         dmarc("v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@{d}")),
    Case("dmarc-no-rua", {"DMARC-NO-RUA"}, dmarc("v=DMARC1; p=reject")),
    Case("dmarc-ext-unauth", {"DMARC-EXT-UNAUTH"},
         dmarc("v=DMARC1; p=reject; rua=mailto:dmarc@{d},mailto:agg@reports-vendor.example")),
    Case("dmarc-ruf", {"DMARC-RUF"}, dmarc("v=DMARC1; p=reject; rua=mailto:dmarc@{d}; ruf=mailto:fail@{d}")),
    Case("dmarc-strict", {"DMARC-STRICT"},
         dmarc("v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:dmarc@{d}")),
    Case("dmarc-sp-weaker", {"DMARC-SP-WEAKER"}, dmarc("v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@{d}")),
    # DKIM
    Case("dkim-missing", {"DKIM-MISSING"}, {"s1._domainkey.{d}": {}}),
    Case("dkim-revoked", {"DKIM-REVOKED"}, dkim("v=DKIM1; k=rsa; p=")),
    Case("dkim-512", {"DKIM-WEAK-KEY"}, dkim(f"v=DKIM1; k=rsa; p={rsa_key_b64(512)}")),
    Case("dkim-1024", {"DKIM-1024"}, dkim(f"v=DKIM1; k=rsa; p={rsa_key_b64(1024)}")),
    Case("dkim-bad-base64", {"DKIM-MALFORMED"}, dkim("v=DKIM1; k=rsa; p=MIIBIjANBg*not-base64*")),
    Case("dkim-duplicate-tag", {"DKIM-MALFORMED"}, dkim(f"v=DKIM1; k=rsa; k=rsa; p={KEY_2048}")),
    # MTA-STS / TLS-RPT (optional extras)
    Case("mtasts-missing", {"MTASTS-MISSING"}, {"_mta-sts.{d}": {}}),
    Case("mtasts-bad-id", {"MTASTS-SYNTAX"}, {"_mta-sts.{d}": {"TXT": ["v=STSv1; id=2026-11-30"]}}),
    Case("tlsrpt-missing", {"TLSRPT-MISSING"}, {"_smtp._tls.{d}": {}}),
    Case("tlsrpt-bad-rua", {"TLSRPT-SYNTAX"}, {"_smtp._tls.{d}": {"TXT": ["v=TLSRPTv1; rua=tls@{d}"]}}),
]

# Controls: correct setups that must produce no finding at all.
CONTROLS = [
    Case("clean", set()),
    Case("spf-exactly-ten", set(), spf(f"v=spf1 {TEN} -all")),
    Case("dmarc-ext-authorized", set(),
         {"_dmarc.{d}": {"TXT": ["v=DMARC1; p=reject; rua=mailto:agg@reports-vendor.example"]},
          "{d}._report._dmarc.reports-vendor.example": {"TXT": ["v=DMARC1"]}}),
    Case("dkim-ed25519-and-pkcs1", set(),
         {"s2._domainkey.{d}": {"TXT": [f"v=DKIM1; k=ed25519; p={ed25519_key_b64()}"]},
          "s3._domainkey.{d}": {"TXT": [f"k=rsa; p={rsa_key_b64(2048, pkcs1=True)}"]}},
         selectors=("s1", "s2", "s3")),
]

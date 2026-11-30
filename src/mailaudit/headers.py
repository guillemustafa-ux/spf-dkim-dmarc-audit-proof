"""Header reader: explains a received message's DMARC outcome (S5).

Reads Authentication-Results (RFC 8601), Received-SPF (RFC 7208 §9.1) and
DKIM-Signature (RFC 6376 §3.5) headers and recomputes DMARC (RFC 7489 §3.1,
§4.2) from the results the receiver recorded. Signatures are not verified
cryptographically: their results come from the trusted receiver.
"""
from __future__ import annotations

import email
import re
from dataclasses import dataclass, field
from email import policy

from mailaudit.orgdomain import aligned, normalize

_MODE = {"r": "relaxed", "s": "strict"}


@dataclass
class DkimSignature:
    domain: str
    selector: str | None
    result: str | None  # None: no result recorded by the trusted receiver
    aligned: bool = False


@dataclass
class HeaderVerdict:
    from_domain: str | None
    authserv_id: str | None
    authserv_assumed: bool
    ignored_results: int
    spf_result: str | None
    spf_domain: str | None
    spf_identity: str | None  # "mailfrom" or "helo"
    spf_source: str | None  # "authentication-results" or "received-spf"
    spf_aligned: bool
    dkim: list[DkimSignature]
    dmarc: str  # "pass", "fail" or "undetermined"
    receiver_dmarc: str | None
    disagreement: bool
    adkim: str
    aspf: str
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _strip_comments(value: str) -> str:
    """Remove RFC 5322 comments (nested parentheses) outside quoted strings."""
    out, depth, quoted, escaped = [], 0, False, False
    for ch in value:
        if escaped:
            escaped = False
            if depth == 0:
                out.append(ch)
            continue
        if ch == "\\":
            escaped = True
            if depth == 0:
                out.append(ch)
            continue
        if quoted:
            out.append(ch)
            if ch == '"':
                quoted = False
        elif ch == '"' and depth == 0:
            quoted = True
            out.append(ch)
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return " ".join("".join(out).split())


def _split_outside_quotes(value: str, sep: str | None) -> list[str]:
    """Split on `sep` (None = whitespace) where not inside a quoted string."""
    parts, cur, quoted = [], [], False
    for ch in value:
        if ch == '"':
            quoted = not quoted
            cur.append(ch)
        elif not quoted and (ch == sep or (sep is None and ch.isspace())):
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1].replace('\\"', '"')
    return value


def _parse_auth_results(value: str) -> tuple[str, list[tuple[str, str, dict]]]:
    """Return (authserv-id, [(method, result, properties)]) for one header."""
    segments = _split_outside_quotes(_strip_comments(value), ";")
    if not segments:
        return "", []
    authserv_id = normalize(segments[0].split()[0])
    results = []
    for seg in segments[1:]:
        tokens = _split_outside_quotes(seg, None)
        if not tokens or "=" not in tokens[0]:
            continue  # "none" or malformed
        method, result = tokens[0].split("=", 1)
        props = {}
        for tok in tokens[1:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                props[k.strip().lower()] = _unquote(v.strip())
        results.append((method.split("/")[0].strip().lower(), result.strip().lower(), props))
    return authserv_id, results


def _domain_of(identity: str | None) -> str | None:
    """Domain part of a mailbox or bare domain; None for an empty/null path."""
    if identity is None:
        return None
    s = identity.strip().strip("<>").strip()
    if not s:
        return None
    return normalize(s.rsplit("@", 1)[-1]) or None


def _tag_list(value: str) -> dict[str, str]:
    tags = {}
    for part in value.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = "".join(v.split())
    return tags


def _from_domain(msg) -> tuple[str | None, str | None]:
    """(domain, problem). DMARC needs exactly one author domain (RFC 7489 §6.6.1)."""
    headers = msg.get_all("From") or []
    addresses = []
    for h in headers:
        try:
            addresses.extend(h.addresses)
        except AttributeError:  # unparsable header degraded to plain text
            addresses.extend(a for a in str(h).split(",") if a.strip())
    if not addresses:
        return None, ("No From header (or no address in it): this reader needs exactly one author "
                      "domain to compute DMARC (RFC 7489 §6.6.1).")
    if len(addresses) > 1:
        return None, (f"{len(addresses)} addresses in From: this reader needs exactly one author "
                      "domain to compute DMARC (RFC 7489 §6.6.1).")
    addr = addresses[0]
    domain = getattr(addr, "domain", None) or _domain_of(str(addr))
    if not domain:
        return None, "The From address has no domain: DMARC cannot be computed (RFC 7489 §6.6.1)."
    return normalize(domain), None


def analyze(raw: str, authserv_id: str | None = None, adkim: str = "r", aspf: str = "r") -> HeaderVerdict:
    msg = email.message_from_string(raw, policy=policy.default)
    from_domain, from_problem = _from_domain(msg)
    reasons: list[str] = [from_problem] if from_problem else []
    notes: list[str] = []

    # Authentication-Results: trust only the receiver's own header (RFC 8601 §5).
    parsed = [_parse_auth_results(str(h)) for h in (msg.get_all("Authentication-Results") or [])]
    assumed = False
    if authserv_id is None and parsed:
        authserv_id, assumed = parsed[0][0], True
        notes.append(f"No authserv-id given: trusted the topmost Authentication-Results header "
                     f"({authserv_id}). Pass the receiver's authserv-id to ignore headers added "
                     f"by other hosts.")
    notes.append("A header forged with the receiver's own authserv-id is only removed if the "
                 "receiving border MTA strips it (RFC 8601 §5, §7.1); this reader cannot tell.")
    wanted = normalize(authserv_id) if authserv_id else None
    trusted = [r for aid, rs in parsed if aid == wanted for r in rs]
    ignored = sum(1 for aid, _ in parsed if aid != wanted)
    if ignored:
        notes.append(f"{ignored} Authentication-Results header(s) with another authserv-id ignored (RFC 8601 §5).")
    if parsed and not any(aid == wanted for aid, _ in parsed):
        notes.append(f"No Authentication-Results header from {wanted} was found.")
    elif not parsed:
        notes.append("No Authentication-Results header was found.")

    # SPF: trusted A-R first, Received-SPF as fallback.
    spf_result = spf_domain = spf_identity = spf_source = None
    spf_entry = next(((r, p) for m, r, p in trusted if m == "spf"), None)
    if spf_entry is not None:
        spf_result, spf_ar = spf_entry
        spf_source = "authentication-results"
        mailfrom, helo = spf_ar.get("smtp.mailfrom"), spf_ar.get("smtp.helo")
    else:
        # Received-SPF has no authserv-id, so a sender can forge it: only used when the
        # caller did not ask to trust one receiver.
        rspf = (msg.get_all("Received-SPF") or []) if assumed or wanted is None else []
        mailfrom = helo = None
        if rspf:
            value = _strip_comments(str(rspf[0]))
            spf_result = value.split()[0].lower() if value.split() else None
            spf_source = "received-spf"
            kv = {k.lower(): _unquote(v) for k, v in re.findall(r'([\w-]+)=("[^"]*"|[^;\s]+)', value)}
            mailfrom, helo = kv.get("envelope-from"), kv.get("helo")
            notes.append("SPF taken from the topmost Received-SPF header: no trusted "
                         "Authentication-Results carried an spf result. Received-SPF has no "
                         "authserv-id, so it can be forged by the sender; pass --authserv-id to "
                         "ignore it.")
    if spf_source:
        spf_domain = _domain_of(mailfrom)
        spf_identity = "mailfrom"
        if spf_domain is None:
            spf_domain, spf_identity = _domain_of(helo), "helo"
            notes.append(f"MAIL FROM was empty (null reverse-path): SPF identity is the HELO name "
                         f"{spf_domain} (RFC 7208 §2.3, RFC 7489 §3.1.2).")
    spf_aligned = bool(from_domain and spf_domain and aligned(spf_domain, from_domain, aspf))

    # DKIM: signatures in the message, results from the trusted receiver.
    ar_dkim = []
    for m, r, p in trusted:
        if m == "dkim" and r != "none":
            d = p.get("header.d") or _domain_of(p.get("header.i"))
            if d:
                ar_dkim.append([normalize(d), (p.get("header.s") or "").lower() or None, r, False])
    sigs = []
    for h in msg.get_all("DKIM-Signature") or []:
        tags = _tag_list(str(h))
        d, s = normalize(tags.get("d", "")), (tags.get("s") or "").lower() or None
        match = next((a for a in ar_dkim if not a[3] and a[0] == d and (a[1] is None or s is None or a[1] == s)), None)
        if match:
            match[3] = True
        sigs.append(DkimSignature(d, s, match[2] if match else None))
    sigs += [DkimSignature(d, s, r) for d, s, r, used in ar_dkim if not used]
    for sig in sigs:
        sig.aligned = bool(from_domain and sig.domain and aligned(sig.domain, from_domain, adkim))
    if sigs:
        notes.append("DKIM signatures are not verified cryptographically here; results come from the receiver's Authentication-Results.")

    # Reasons, then verdict.
    if from_domain:
        mode = _MODE.get(aspf, aspf)
        if spf_result is None:
            reasons.append("No SPF result was found in the trusted headers.")
        elif spf_result == "pass":
            how = f"aligned with {from_domain}" if spf_aligned else f"which is not aligned with {from_domain}"
            reasons.append(f"SPF passed for {spf_domain}, {how} ({mode})")
        else:
            reasons.append(f"SPF result was {spf_result} for {spf_domain}; only an SPF pass can count for DMARC")
        mode = _MODE.get(adkim, adkim)
        for sig in sigs:
            sel = f" (selector {sig.selector})" if sig.selector else ""
            if sig.result is None:
                reasons.append(f"DKIM signature d={sig.domain} s={sig.selector} was not evaluated by the receiver")
            elif sig.result == "pass":
                how = f"aligned with {from_domain}" if sig.aligned else f"which is not aligned with {from_domain}"
                reasons.append(f"DKIM passed for {sig.domain}{sel}, {how} ({mode})")
            else:
                reasons.append(f"DKIM result was {sig.result} for {sig.domain}{sel}; only a DKIM pass can count for DMARC")
        if not sigs:
            reasons.append("No DKIM signature or DKIM result was found.")

    spf_ok = spf_result == "pass" and spf_aligned
    dkim_ok = any(s.result == "pass" and s.aligned for s in sigs)
    if not from_domain:
        dmarc = "undetermined"
    elif spf_ok or dkim_ok:
        dmarc = "pass"
        via = " and ".join(x for x, ok in (("SPF", spf_ok), ("DKIM", dkim_ok)) if ok)
        reasons.append(f"DMARC passes: aligned {via} pass for {from_domain}")
    else:
        dmarc = "fail"
        reasons.append("No aligned pass: DMARC fails. If the sender publishes p=quarantine or "
                       "p=reject, a receiver that applies DMARC policy may quarantine or reject "
                       "this message (receivers can apply local policy, RFC 7489 §6.7)")

    receiver_dmarc = next((r for m, r, _ in trusted if m == "dmarc"), None)
    disagreement = receiver_dmarc in ("pass", "fail") and dmarc in ("pass", "fail") and receiver_dmarc != dmarc
    if disagreement:
        reasons.append(f"The receiver reported dmarc={receiver_dmarc}, but these headers compute {dmarc}; "
                       "the receiver may have used results not recorded here (for example ARC or a local override). Check before acting.")

    return HeaderVerdict(from_domain, wanted, assumed, ignored, spf_result, spf_domain, spf_identity,
                         spf_source, spf_aligned, sigs, dmarc, receiver_dmarc, disagreement,
                         adkim, aspf, reasons, notes)


def render_markdown(v: HeaderVerdict) -> str:
    lines = ["# Message authentication", ""]
    lines.append(f"- From domain: {v.from_domain or '(not determinable)'}")
    lines.append(f"- Trusted authserv-id: {v.authserv_id or '(none)'}" + (" (assumed: topmost header)" if v.authserv_assumed else ""))
    if v.spf_source:
        lines.append(f"- SPF: {v.spf_result} for {v.spf_domain} ({v.spf_identity}, from {v.spf_source}); "
                     f"{'aligned' if v.spf_aligned else 'not aligned'} ({_MODE.get(v.aspf, v.aspf)})")
    else:
        lines.append("- SPF: no result")
    for s in v.dkim:
        result = s.result or "not evaluated by the receiver"
        lines.append(f"- DKIM d={s.domain} s={s.selector or '-'}: {result}; "
                     f"{'aligned' if s.aligned else 'not aligned'} ({_MODE.get(v.adkim, v.adkim)})")
    lines.append(f"- DMARC: {v.dmarc} (computed)")
    if v.receiver_dmarc:
        flag = " -- disagrees with the computed result" if v.disagreement else ""
        lines.append(f"- Receiver's own result: dmarc={v.receiver_dmarc}{flag}")
    lines += ["", "## Why", ""] + [f"{i}. {r}" for i, r in enumerate(v.reasons, 1)]
    if v.notes:
        lines += ["", "## Notes", ""] + [f"- {n}" for n in v.notes]
    lines += ["", "Authentication is one input to filtering; sender reputation and content also count. "
              "This reader explains authentication and alignment only.", ""]
    return "\n".join(lines)

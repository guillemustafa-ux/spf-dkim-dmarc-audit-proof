# spf-dkim-dmarc-audit-proof

A command-line audit of a domain's SPF, DKIM and DMARC records that writes a report
with findings ranked by severity and a fix for each, compares two runs of the same
domain (before/after), and prints a staged plan from `p=none` to `p=reject`. The audit
reads DNS only. Every finding names its RFC section; the rules that rest on a specific RFC
sentence are quoted in [docs/sources.md](docs/sources.md).

| What SPF/DKIM/DMARC audit jobs ask for (paraphrased) | Where it is covered |
|---|---|
| Fix SPF so it stays under 10 lookups | `SPF-LOOKUP-LIMIT`, counted recursively; tests c1-c9 prove the count with concrete records |
| DKIM enabled for every sender | one DKIM check per selector you name (`-s`): missing, revoked, weak or malformed keys |
| Take DMARC from none to quarantine to reject | `mailaudit plan`: the staged path, with what to check in the aggregate reports before each step |
| A one-page before/after report per domain | `mailaudit compare`: [examples/before-after.md](examples/before-after.md) |
| DNS-only access | the audit makes read-only DNS queries; it needs no mailbox or sending-platform access |
| A written root-cause report with evidence | the audit report (record observed, RFC section, fix) and `mailaudit headers` for one received message |

## What it proves

- **Findings ranked by severity, each with evidence and a fix.** Sample:
  [examples/before-report.md](examples/before-report.md) on the fictitious domain
  `acme-shop.example`: 2 critical, 2 high, 3 medium, 2 info.
- **Before/after.** The same domain after the fixes:
  [examples/before-after.md](examples/before-after.md) reads "7 of 9 findings closed,
  2 still open, 2 new" (the two new ones are the intended `p=quarantine; pct=25` step).
  The before/after is shown on fixture data, not on a live domain.
- **The SPF lookup count is right at the edges.** Exactly 10 DNS-querying terms passes and
  11 fails; nested includes are counted; `ip4`, `ip6` and `all` are not; `redirect` is
  counted only when there is no `all` (tests c1-c9).
- **Every planted error is detected.** 34 fictitious domains, each a clean baseline with one
  error planted, produce exactly their expected finding IDs: 34 of 34. Four correct setups
  produce no finding at all.
- **The suite bites.** Nine patches each switch off one check; each must turn specific tests
  red, and CI runs every one.

## Run it

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[test]"
python -m pytest -q                                   # 102 tests

# Offline, against the sample zone (exit 1: critical or high findings present)
mailaudit audit acme-shop.example -s s1 -s s2 --zone-file examples/zones/before.json --json before.json
mailaudit audit acme-shop.example -s s1 -s s2 --zone-file examples/zones/after.json --json after.json
mailaudit compare before.json after.json             # one-page before/after
mailaudit plan after.json                            # staged plan to p=reject

# Live DNS, read-only (DKIM selectors are not discoverable from DNS: name them)
mailaudit audit yourdomain.com -s s1 -s s2 --md REPORT.md

# One received message: why it passed or failed DMARC
mailaudit headers message.eml --authserv-id mx.yourprovider.example

# DMARC aggregate reports (.xml, .gz, .zip); the plan holds while any source fails
mailaudit rua reports/*.zip
mailaudit plan after.json --rua reports/*.zip

python scripts/footgun.py --all                      # all nine footguns must PASS
python scripts/build_examples.py                     # regenerate examples/ (test e1 checks they match)
```

`audit` exits 1 when any finding is critical or high, 0 otherwise.

## What it checks

| Area | Findings (ID, severity) | Rule |
|---|---|---|
| SPF | `SPF-MISSING` high, `SPF-MULTIPLE` critical, `SPF-PASS-ALL` critical (also an included record ending in `+all`), `SPF-NEUTRAL-ALL` high, `SPF-SOFTFAIL-ALL` low, `SPF-NO-ALL` medium, `SPF-LOOKUP-LIMIT` critical, `SPF-MX-LIMIT` critical, `SPF-VOID-LIMIT` high, `SPF-TARGET-NONE` critical, `SPF-PTR` medium, `SPF-SYNTAX` critical (unknown mechanism, invalid ip4/ip6 address or prefix, include/exists without a domain, invalid modifier name, redirect or exp twice), `SPF-AFTER-ALL` info, `SPF-MACRO` info, `SPF-DNS-ERROR` medium | RFC 7208 |
| DMARC | `DMARC-MISSING` high, `DMARC-MULTIPLE` high, `DMARC-INVALID` high, `DMARC-P-NONE` medium, `DMARC-P-QUARANTINE` low, `DMARC-PCT` medium, `DMARC-NO-RUA` medium, `DMARC-EXT-UNAUTH` medium, `DMARC-RUF` info, `DMARC-STRICT` info, `DMARC-SP-WEAKER` medium, `DMARC-DNS-ERROR` medium | RFC 7489 |
| DKIM, per selector | `DKIM-MISSING` high, `DKIM-REVOKED` medium, `DKIM-WEAK-KEY` critical (under 1024 bits), `DKIM-1024` medium (1024 to 2047 bits), `DKIM-MALFORMED` high, `DKIM-MULTIPLE` medium, `DKIM-DNS-ERROR` medium | RFC 6376, RFC 8301 |
| Optional extras | `MTASTS-MISSING` info, `MTASTS-SYNTAX` low, `TLSRPT-MISSING` info, `TLSRPT-SYNTAX` low, `MTASTS-DNS-ERROR` info (DNS records only) | RFC 8461, RFC 8460 |

A DNS error (a timeout, for example) on any query the audit makes, record lookups and
`a`/`mx`/`exists` targets included, is reported as a `*-DNS-ERROR` finding, never as a
missing record. `~all` is reported as low, not as an error; RFC 7489 §10.1 notes that `-all`
can cause rejection before any DMARC processing takes place. Strict alignment (`adkim=s`,
`aspf=s`) is reported as info, with what it can break. A test (x10) fails if the code can
emit a finding ID that this table does not list.

### How the SPF count works

The record's syntax is checked first (RFC 7208 §4.6); a syntax error makes the whole
record permerror, and the well-formed terms are still walked so every other defect is
reported too. The record is walked the way an
evaluator would walk it for a sender that matches no term, which is the worst case: every
`include`, `a`, `mx`, `ptr`, `exists` and `redirect` up to the first `all` is counted,
through every nested include (§4.6.4); terms after the first `all` are never evaluated
(§5.1) and are reported as info. A real evaluation stops at the first matching term, so a
record over the limit can still pass for senders listed early; the rest get permerror.
Targets are resolved as for an IPv4 client. Macro targets (`%{...}`), in mechanisms and in
`redirect=`, are counted but not expanded. An `mx` term whose MX set has more than 10 hosts is
reported as permerror; [docs/sources.md](docs/sources.md) quotes the sentence and states
how it is read. Void lookups are counted per term.

### The header reader

`mailaudit headers` takes a received message and reports the From domain, the SPF result
and the domain it checked, each DKIM signature with its result, whether each aligns with
From (relaxed or strict), and the DMARC verdict with the reason in plain English. Results
come from the receiver's `Authentication-Results` header; signatures are not re-verified.
Pass `--authserv-id` to ignore headers added by other hosts; a header forged with the
receiver's own id can only be removed by the receiving border MTA (RFC 8601 §5, §7.1).
Without `--authserv-id`, when no trusted `Authentication-Results` carries an SPF result,
the topmost `Received-SPF` header is used and the report says so: it has no authserv-id,
so a sender can forge it. With `--authserv-id`, `Received-SPF` is ignored.

## The suite bites: footguns

Each patch in `footguns/` switches off one check. `scripts/footgun.py` applies it, runs the
suite, reverts it, and passes only if exactly the tests named in `footguns/manifest.json`
fail. The mapping is the observed one; tests are not edited to fit it.

| Footgun | What it breaks | Tests that go red |
|---|---|---|
| `spf-include-not-followed` | included records are not walked | c3, planted `spf-include-pass-all`, m0 |
| `spf-limit-off-by-one` | 11 lookups pass | c2, c3, y1, planted `spf-lookup-limit`, m0, e1 |
| `spf-void-not-counted` | void lookups ignored | c8, c9, planted `spf-void-limit`, m0, e1 |
| `spf-mx-hosts-not-capped` | 11 MX hosts accepted | c7, planted `spf-mx-limit`, m0 |
| `dmarc-external-rua-trusted` | reports to another domain accepted without its consent | planted `dmarc-ext-unauth`, x3, m0 |
| `dmarc-multiple-takes-first` | two DMARC records read as one | planted `dmarc-multiple`, d3, m0 |
| `dkim-1024-not-flagged` | 1024-bit keys pass silently | planted `dkim-1024`, t1, t3, a2, m0, e1 |
| `headers-trust-every-ar` | a forged Authentication-Results counts | h3 |
| `rua-no-size-cap` | compressed reports decompressed without the 50 MB cap | r4 (gz, zip) |

Measured on 2026-11-30: nine of nine `PASS`. Building them found one dead branch (a
fallback for bare RSA keys that the key loader already handles); it was removed.

## Limitations, stated plainly

- **Authentication is one part of inbox placement.** Sender reputation, content and
  recipient engagement also count. This tool checks DNS records and explains authentication
  results; it does not measure or promise inbox placement.
- **Fixture data, not a client domain.** The sample reports and the before/after come from
  fictitious `.example` domains. The tool has not been used on a client's domain.
- **Static SPF analysis.** The count is the worst case for a sender that matches nothing;
  macros are not expanded; resolution follows an IPv4 client.
- **DKIM selectors must be named.** DNS cannot list them; a selector you do not pass is not
  checked.
- **MTA-STS and TLS-RPT: DNS records only.** The MTA-STS policy file served over HTTPS is
  not fetched.
- **The header reader trusts the receiver's results.** It does not verify DKIM signatures
  and cannot detect a header forged with the receiver's own authserv-id.
- **DMARC aggregate reports are summarized, not validated.** Counts are taken as the
  reporter wrote them.
- **RFC 7489 is the DMARC reference.** Checks follow its text as quoted in
  [docs/sources.md](docs/sources.md).
- **The planted set is finite.** The audit finds what it checks; the "What it checks" table
  lists every finding ID the code can emit (test x10 enforces it).
- **SPF syntax is checked for the cases listed in the table**, not against the full ABNF:
  macro syntax and `a`/`mx` prefix lengths are not validated.
- **Non-mailto report URIs** (`rua=https:...`) are reported as `DMARC-INVALID` and not
  checked further.

## Layout

```
src/mailaudit/     resolver, spf, dmarc, dkim, mtasts, audit, report, compare, plan, headers, rua, cli
tests/             planted.py (34 planted errors + 4 controls), test_*.py, fixtures/ (.eml, rua XML)
footguns/          nine patches + manifest.json
scripts/           footgun.py, build_examples.py
examples/          sample zones, reports, before/after, plan, header and rua reports
docs/sources.md    the RFC sentences the rules rest on
```

## License

MIT. See [LICENSE](LICENSE).

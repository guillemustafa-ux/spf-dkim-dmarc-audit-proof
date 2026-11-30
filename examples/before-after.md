# Before/after: acme-shop.example

Before: 2026-11-16 (9 findings) · After: 2026-11-30 (4 findings)

> Authentication is one input to inbox filtering. Sender reputation, content and recipient engagement also count; this report checks DNS records only and does not measure or promise inbox placement.

<!-- compare-stats domain=acme-shop.example before=9 closed=7 open=2 new=2 -->

**7 of 9 findings closed**, 2 still open, 2 new.

| Status | Severity | Finding |
|---|---|---|
| Closed | critical | SPF-LOOKUP-LIMIT: 11 DNS-querying terms, limit is 10 (permerror) |
| Closed | critical | SPF-TARGET-NONE (retired-esp.example): include target has no SPF record (permerror) |
| Closed | high | DKIM-MISSING (s2): No DKIM key at selector s2 |
| Closed | high | SPF-NEUTRAL-ALL: ?all gives no protection (neutral) |
| Closed | medium | DKIM-1024 (s1): 1024-bit RSA key: allowed, below the recommended 2048 |
| Closed | medium | DMARC-NO-RUA: No rua: no aggregate reports to steer the rollout |
| Closed | medium | DMARC-P-NONE: p=none: monitoring only, spoofed mail is not stopped |
| Still open | info | MTASTS-MISSING: No MTA-STS record (optional) |
| Still open | info | TLSRPT-MISSING: No TLS-RPT record (optional) |
| New | medium | DMARC-PCT: pct=25: the policy applies to 25% of failing mail |
| New | low | DMARC-P-QUARANTINE: p=quarantine: one step short of reject |

| Check | Before | After |
|---|---|---|
| SPF record | `v=spf1 include:_spf.esp.example include:inc0.esp.example include:inc1.esp.example include:inc2.esp.example include:inc3.esp.example include:inc4.esp.example include:inc5.esp.example include:inc6.esp.example include:inc7.esp.example include:inc8.esp.example include:retired-esp.example ?all` | `v=spf1 include:_spf.esp.example -all` |
| SPF DNS lookups | 11 of 10 | 1 of 10 |
| SPF void lookups | 1 of 2 | 0 of 2 |
| DMARC record | `v=DMARC1; p=none` | `v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@acme-shop.example` |
| DMARC policy | p=none, pct=100 | p=quarantine, pct=25 |
| DKIM selector s1 | rsa 1024 bits | rsa 2048 bits |
| DKIM selector s2 | no usable key | rsa 2048 bits |

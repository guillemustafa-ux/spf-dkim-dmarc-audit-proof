# Email authentication audit: acme-shop.example

Date: 2026-11-30 · DKIM selectors checked: s1, s2 · Source: DNS, read-only

> Authentication is one input to inbox filtering. Sender reputation, content and recipient engagement also count; this report checks DNS records only and does not measure or promise inbox placement.

<!-- audit-stats domain=acme-shop.example findings=4 critical=0 high=0 medium=1 low=1 info=2 -->

**0 critical · 0 high · 1 medium · 1 low · 2 info**

## Observed

| Check | Observed |
|---|---|
| SPF record | `v=spf1 include:_spf.esp.example -all` |
| SPF DNS lookups | 1 of 10 |
| SPF void lookups | 0 of 2 |
| DMARC record | `v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@acme-shop.example` |
| DMARC policy | p=quarantine, pct=25 |
| DKIM selector s1 | rsa 2048 bits |
| DKIM selector s2 | rsa 2048 bits |

## Findings

### 1. [medium] DMARC-PCT: pct=25: the policy applies to 25% of failing mail

- **Evidence:** `v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@acme-shop.example`
- **Reference:** RFC 7489 §6.3, §6.6.4
- **Fix:** Raise pct to 100 when the reports allow. Mail not selected by pct gets normal local classification under p=quarantine, and is treated as quarantine under p=reject.

### 2. [low] DMARC-P-QUARANTINE: p=quarantine: one step short of reject

- **Evidence:** `v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@acme-shop.example`
- **Reference:** RFC 7489 §6.3
- **Fix:** Move to p=reject once the rua reports show no legitimate source failing.

### 3. [info] MTASTS-MISSING: No MTA-STS record (optional)

- **Evidence:** `_mta-sts.acme-shop.example: none`
- **Reference:** RFC 8461 §3.1
- **Fix:** Optional: publish an MTA-STS policy to require TLS for inbound mail.

### 4. [info] TLSRPT-MISSING: No TLS-RPT record (optional)

- **Evidence:** `_smtp._tls.acme-shop.example: none`
- **Reference:** RFC 8460 §3
- **Fix:** Optional: publish v=TLSRPTv1; rua=mailto:<addr> to receive TLS reports.

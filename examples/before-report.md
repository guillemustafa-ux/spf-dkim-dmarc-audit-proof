# Email authentication audit: acme-shop.example

Date: 2026-11-16 · DKIM selectors checked: s1, s2 · Source: DNS, read-only

> Authentication is one input to inbox filtering. Sender reputation, content and recipient engagement also count; this report checks DNS records only and does not measure or promise inbox placement.

<!-- audit-stats domain=acme-shop.example findings=9 critical=2 high=2 medium=3 low=0 info=2 -->

**2 critical · 2 high · 3 medium · 0 low · 2 info**

## Observed

| Check | Observed |
|---|---|
| SPF record | `v=spf1 include:_spf.esp.example include:inc0.esp.example include:inc1.esp.example include:inc2.esp.example include:inc3.esp.example include:inc4.esp.example include:inc5.esp.example include:inc6.esp.example include:inc7.esp.example include:inc8.esp.example include:retired-esp.example ?all` |
| SPF DNS lookups | 11 of 10 |
| SPF void lookups | 1 of 2 |
| DMARC record | `v=DMARC1; p=none` |
| DMARC policy | p=none, pct=100 |
| DKIM selector s1 | rsa 1024 bits |
| DKIM selector s2 | no usable key |

## Findings

### 1. [critical] SPF-LOOKUP-LIMIT: 11 DNS-querying terms, limit is 10 (permerror)

- **Evidence:** `11 of 10: 1. acme-shop.example: include:_spf.esp.example; 2. acme-shop.example: include:inc0.esp.example; 3. acme-shop.example: include:inc1.esp.example; 4. acme-shop.example: include:inc2.esp.example; 5. acme-shop.example: include:inc3.esp.example; 6. acme-shop.example: include:inc4.esp.example; 7. acme-shop.example: include:inc5.esp.example; 8. acme-shop.example: include:inc6.esp.example; 9. acme-shop.example: include:inc7.esp.example; 10. acme-shop.example: include:inc8.esp.example; 11. acme-shop.example: include:retired-esp.example`
- **Reference:** RFC 7208 §4.6.4
- **Fix:** Remove includes for senders no longer used, replace a/mx with ip4/ip6, or move a sender to a subdomain with its own SPF record.

### 2. [critical] SPF-TARGET-NONE (retired-esp.example): include target has no SPF record (permerror)

- **Evidence:** `include:retired-esp.example -> no v=spf1 TXT record`
- **Reference:** RFC 7208 §5.2, §6.1
- **Fix:** Remove include:retired-esp.example or replace it with the sender's current SPF include.

### 3. [high] DKIM-MISSING (s2): No DKIM key at selector s2

- **Evidence:** `s2._domainkey.acme-shop.example: nxdomain`
- **Reference:** RFC 6376 §3.6.2.2
- **Fix:** Publish the key the sending service gives you for this selector, or remove the selector from the audit if it is no longer used.

### 4. [high] SPF-NEUTRAL-ALL: ?all gives no protection (neutral)

- **Evidence:** `v=spf1 include:_spf.esp.example include:inc0.esp.example include:inc1.esp.example include:inc2.esp.example include:inc3.esp.example include:inc4.esp.example include:inc5.esp.example include:inc6.esp.example include:inc7.esp.example include:inc8.esp.example include:retired-esp.example ?all`
- **Reference:** RFC 7208 §8.2
- **Fix:** Replace ?all with -all, or ~all during a rollout.

### 5. [medium] DKIM-1024 (s1): 1024-bit RSA key: allowed, below the recommended 2048

- **Evidence:** `s1._domainkey.acme-shop.example: 1024 bits`
- **Reference:** RFC 8301 §3.2
- **Fix:** Rotate to a 2048-bit key on a new selector when the sender supports it.

### 6. [medium] DMARC-NO-RUA: No rua: no aggregate reports to steer the rollout

- **Evidence:** `v=DMARC1; p=none`
- **Reference:** RFC 7489 §6.3, §7.2
- **Fix:** Add rua=mailto:<reports@acme-shop.example>.

### 7. [medium] DMARC-P-NONE: p=none: monitoring only, spoofed mail is not stopped

- **Evidence:** `v=DMARC1; p=none`
- **Reference:** RFC 7489 §6.3
- **Fix:** Read the rua reports, fix unaligned senders, then move to p=quarantine.

### 8. [info] MTASTS-MISSING: No MTA-STS record (optional)

- **Evidence:** `_mta-sts.acme-shop.example: none`
- **Reference:** RFC 8461 §3.1
- **Fix:** Optional: publish an MTA-STS policy to require TLS for inbound mail.

### 9. [info] TLSRPT-MISSING: No TLS-RPT record (optional)

- **Evidence:** `_smtp._tls.acme-shop.example: none`
- **Reference:** RFC 8460 §3
- **Fix:** Optional: publish v=TLSRPTv1; rua=mailto:<addr> to receive TLS reports.

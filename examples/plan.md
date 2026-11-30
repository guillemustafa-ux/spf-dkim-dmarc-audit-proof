# Staged plan to p=reject: acme-shop.example

## 1. Fix SPF and DKIM for every sender (done)

Record: `(no DMARC change)`

Every service that sends as this domain signs with DKIM d= in this domain or sends from an SPF-aligned return path. Re-run the audit until no SPF/DKIM blocker is left.

## 2. Monitor (done)

Record: `v=DMARC1; p=none; rua=mailto:dmarc@acme-shop.example`

Collect reports; with p=none the domain owner "requests no specific action be taken regarding delivery of messages" (RFC 7489 §6.3). In the aggregate reports since the last change: every source you recognize passes DKIM or SPF *aligned* with the From domain; every source failing DMARC is either fixed or confirmed as not yours. Wait at least one full reporting interval (ri= defaults to 86400 seconds, RFC 7489 §6.3) after each change.

## 3. Quarantine a sample (current step)

Record: `v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@acme-shop.example`

The policy applies to 25% of failing mail; the rest gets the receiver's normal classification (RFC 7489 §6.6.4). In the aggregate reports since the last change: every source you recognize passes DKIM or SPF *aligned* with the From domain; every source failing DMARC is either fixed or confirmed as not yours. Wait at least one full reporting interval (ri= defaults to 86400 seconds, RFC 7489 §6.3) after each change.

## 4. Quarantine all (next)

Record: `v=DMARC1; p=quarantine; rua=mailto:dmarc@acme-shop.example`

The policy asks receivers to quarantine all mail that fails DMARC (RFC 7489 §6.6.4); final disposition is the receiver's local policy (§6.7). In the aggregate reports since the last change: every source you recognize passes DKIM or SPF *aligned* with the From domain; every source failing DMARC is either fixed or confirmed as not yours. Wait at least one full reporting interval (ri= defaults to 86400 seconds, RFC 7489 §6.3) after each change.

## 5. Reject (next)

Record: `v=DMARC1; p=reject; rua=mailto:dmarc@acme-shop.example`

The policy asks receivers to reject mail that fails DMARC (RFC 7489 §6.6.4; §6.7). Keep reading the reports: a sender added later without aligned DKIM or aligned SPF fails DMARC from its first message.

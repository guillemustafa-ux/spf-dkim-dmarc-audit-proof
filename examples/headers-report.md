# Message authentication

- From domain: acme.example
- Trusted authserv-id: mx.receiver.example (assumed: topmost header)
- SPF: pass for bounce.esp.example (mailfrom, from authentication-results); not aligned (relaxed)
- DKIM d=esp.example s=s1: pass; not aligned (relaxed)
- DMARC: fail (computed)
- Receiver's own result: dmarc=fail

## Why

1. SPF passed for bounce.esp.example, which is not aligned with acme.example (relaxed)
2. DKIM passed for esp.example (selector s1), which is not aligned with acme.example (relaxed)
3. No aligned pass: DMARC fails. If the sender publishes p=quarantine or p=reject, a receiver that applies DMARC policy may quarantine or reject this message (receivers can apply local policy, RFC 7489 §6.7)

## Notes

- No authserv-id given: trusted the topmost Authentication-Results header (mx.receiver.example). Pass the receiver's authserv-id to ignore headers added by other hosts.
- A header forged with the receiver's own authserv-id is only removed if the receiving border MTA strips it (RFC 8601 §5, §7.1); this reader cannot tell.
- DKIM signatures are not verified cryptographically here; results come from the receiver's Authentication-Results.

Authentication is one input to filtering; sender reputation and content also count. This reader explains authentication and alignment only.

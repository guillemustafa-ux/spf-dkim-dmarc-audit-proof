# DMARC aggregate reports

- Reports read: 2
- Messages: 209, of which 47 failed DMARC (neither DKIM nor SPF passed aligned)
- Policy published: domain=acme.example; adkim=r; aspf=r; p=none; sp=none; pct=100
- Policy published: domain=acme.example; adkim=r; aspf=r; p=none; pct=100

## acme.example

| Source IP | Messages | DMARC fail | DKIM only | SPF only | Both |
|---|---:|---:|---:|---:|---:|
| 203.0.113.5 | 45 | 45 | 0 | 0 | 0 |
| 198.51.100.200 | 2 | 2 | 0 | 0 | 0 |
| 192.0.2.10 | 150 | 0 | 0 | 0 | 150 |
| 198.51.100.7 | 9 | 0 | 9 | 0 | 0 |
| 2001:db8::25 | 3 | 0 | 0 | 3 | 0 |

A source that passes on DKIM only usually survives forwarding, while one that passes on SPF only usually does not: forwarding changes the sending IP, and an unmodified message keeps its DKIM signature. This is general DMARC behavior, not a statement about any specific mailbox provider.

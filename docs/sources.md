# Sources

The rules the tool applies that rest on a specific RFC sentence, with that sentence quoted from the RFC text
at `https://www.rfc-editor.org/rfc/rfc<N>.txt` (read 2026-11-30). Quotes are literal;
line breaks are joined.

No statement about a mailbox provider or sending platform (Amazon SES, Google,
Microsoft, Klaviyo or any other) is made in this repository.

## SPF: RFC 7208

| Rule in the code | Section | Literal text |
|---|---|---|
| More than one SPF record is an error (`SPF-MULTIPLE`) | §4.5 | "If the resultant record set includes more than one record, check_host() produces the "permerror" result." |
| Which terms count toward the limit of 10 (`SPF-LOOKUP-LIMIT`) | §4.6.4 | "The following terms cause DNS queries: the "include", "a", "mx", "ptr", and "exists" mechanisms, and the "redirect" modifier. SPF implementations MUST limit the total number of those terms to 10 during SPF evaluation, to avoid unreasonable load on the DNS. If this limit is exceeded, the implementation MUST return "permerror"." |
| ip4, ip6 and all are not counted | §4.6.4 | "The other terms -- the "all", "ip4", and "ip6" mechanisms, and the "exp" modifier -- do not cause DNS queries at the time of SPF evaluation [...] and their use is not subject to this limit." |
| An mx term may not need more than 10 address queries (`SPF-MX-LIMIT`) | §4.6.4 | "the evaluation of each "MX" record MUST NOT result in querying more than 10 address records -- either "A" or "AAAA" resource records. If this limit is exceeded, the "mx" mechanism MUST produce a "permerror" result." |
| Void lookups, limit 2 (`SPF-VOID-LIMIT`) | §4.6.4 | "SPF implementations SHOULD limit "void lookups" to two. [...] Exceeding the limit produces a "permerror" result." |
| A record with no match and no redirect is neutral (`SPF-NO-ALL`) | §4.7 | "If none of the mechanisms match and there is no "redirect" modifier, then the check_host() returns a result of "neutral", just as if "?all" were specified as the last directive." |
| Terms after the first all are not evaluated (`SPF-AFTER-ALL`) | §5.1 | "Mechanisms after "all" will never be tested. Mechanisms listed after "all" MUST be ignored." |
| Syntax is checked before evaluation (`SPF-SYNTAX`) | §4.6 | "The syntax of the record is validated first, and if there are any syntax errors anywhere in the record, check_host() returns immediately with the result "permerror", without further interpretation or evaluation." |
| redirect and exp at most once (`SPF-SYNTAX`) | §6 | "These two modifiers MUST NOT appear in a record more than once each. If they do, then check_host() exits with a result of "permerror"." |
| redirect is ignored when all is present | §5.1 | "Any "redirect" modifier (Section 6.1) MUST be ignored when there is an "all" mechanism in the record, regardless of the relative ordering of the terms." |
| An include target with no SPF record is an error (`SPF-TARGET-NONE`) | §5.2 | Table of include results: "none \| return permerror". |
| A redirect target with no SPF record is an error (`SPF-TARGET-NONE`) | §6.1 | "if no SPF record is found, or if the <target-name> is malformed, the result is a "permerror" rather than "none"." |
| ptr should not be used (`SPF-PTR`) | §5.5 | "This mechanism SHOULD NOT be published." |
| ~all is weaker than -all (`SPF-SOFTFAIL-ALL`, reported as low) | §2.6.5 | "A "softfail" result is a weak statement by the publishing ADMD that the host is probably not authorized." |

How the tool reads §4.6.4 for `mx`: an IPv4 evaluator resolves each MX host with one A
query, so an MX set of more than 10 hosts would need more than 10 address queries; the
tool reports that as permerror. It counts the MX hosts and does not resolve their
addresses, so a host with several addresses is not counted separately. This is the tool's
reading of the sentence above, not a quote.

## DMARC: RFC 7489

| Rule in the code | Section | Literal text |
|---|---|---|
| v=DMARC1 must come first (`DMARC-INVALID`) | §6.3 | "It MUST have the value of "DMARC1". The value of this tag MUST match precisely; if it does not or it is absent, the entire retrieved record MUST be ignored. It MUST be the first tag in the list." |
| Non-DMARC records are discarded, then the org domain is tried | §6.6.3 steps 2-3 | "Records that do not start with a "v=" tag that identifies the current version of DMARC are discarded." / "If the set is now empty, the Mail Receiver MUST query the DNS for a DMARC TXT record at the DNS domain matching the Organizational Domain in place of the RFC5322.From domain in the message (if different)." |
| Two records mean no policy (`DMARC-MULTIPLE`) | §6.6.3 step 5 | "If the remaining set contains multiple records or no records, policy discovery terminates and DMARC processing is not applied to this message." |
| A missing or invalid p (`DMARC-INVALID`) | §6.6.3 step 6 | "if a "rua" tag is present and contains at least one syntactically valid reporting URI, the Mail Receiver SHOULD act as if a record containing a valid "v" tag and "p=none" was retrieved, and continue processing; 2. otherwise, the Mail Receiver applies no DMARC processing to this message." |
| pct (`DMARC-PCT`) | §6.3 | "Percentage of messages from the Domain Owner's mail stream to which the DMARC policy is to be applied." |
| What happens to mail not selected by pct | §6.6.4 | "If the email is not subject to the "quarantine" policy (due to the "pct" tag), the Mail Receiver SHOULD apply local message classification as normal." / "If the email is not subject to the "reject" policy (due to the "pct" tag), the Mail Receiver SHOULD treat the email as though the "quarantine" policy applies." |
| sp, and why it is checked only on org-domain records (`DMARC-SP-WEAKER`) | §6.3 | "If absent, the policy specified by the "p" tag MUST be applied for subdomains. Note that "sp" will be ignored for DMARC records published on subdomains of Organizational Domains due to the effect of the DMARC policy discovery mechanism described in Section 6.6.3." |
| Default report interval, used in the plan | §6.3 | "ri: Interval requested between aggregate reports (plain-text 32-bit unsigned integer; OPTIONAL; default is 86400)." |
| Reports to another domain need its consent (`DMARC-EXT-UNAUTH`) | §7.1 | "When a Mail Receiver discovers a DMARC policy in the DNS, and the Organizational Domain at which that record was discovered is not identical to the Organizational Domain of the host part of the authority component of a [URI] specified in the "rua" or "ruf" tag, the following verification steps are to be taken" / "Prepend the string "_report._dmarc"." / "Prepend the domain name from which the policy was retrieved" / "If the result includes no TXT resource records that pass basic parsing, a positive determination of the external reporting relationship cannot be made; stop." |
| Why -all is not pushed over ~all (`SPF-SOFTFAIL-ALL` fix text) | §10.1 | "Some receiver architectures might implement SPF in advance of any DMARC operations. This means that a "-" prefix on a sender's SPF mechanism, such as "-all", could cause that rejection to go into effect early in handling, causing message rejection before any DMARC processing takes place." |
| ruf (`DMARC-RUF`) | §7.3, §9.1 | "When a Domain Owner requests failure reports for the purpose of forensic analysis, and the Mail Receiver is willing to provide such reports" / "Individual reports can contain message content as well as trace header fields." |
| Receivers decide the final outcome (header reader, plan) | §6.7 | "Final disposition of a message is always a matter of local policy." |

The §7.1 check queries `<policy domain>._report._dmarc.<destination>`. A destination
that authorizes every domain with a wildcard (`*._report._dmarc.<destination>`, also in
§7.1) answers that query through ordinary DNS wildcard matching on a live resolver; the
offline fake resolver used in tests has no wildcard support.

## DKIM: RFC 6376, RFC 8301, RFC 8463

| Rule in the code | Section | Literal text |
|---|---|---|
| A repeated tag invalidates the record (`DKIM-MALFORMED`) | RFC 6376 §3.2 | "Tags with duplicate names MUST NOT occur within a single tag-list; if a tag name does occur more than once, the entire tag-list is invalid." |
| More than one record at a selector (`DKIM-MULTIPLE`) | RFC 6376 §3.6.2.2 | "TXT RRs MUST be unique for a particular selector name; that is, if there are multiple records in an RRset, the results are undefined." |
| A timeout is not a missing key (`DKIM-DNS-ERROR`) | RFC 6376 §6.1.2 | "If the query for the public key fails to respond, the Verifier MAY seek a later verification attempt by returning TEMPFAIL (key unavailable)." |
| Empty p= means revoked (`DKIM-REVOKED`) | RFC 6376 §3.6.1 | "p= Public-key data (base64; REQUIRED). An empty value means that this public key has been revoked." |
| Below 1024 bits is not valid (`DKIM-WEAK-KEY`) | RFC 8301 §3.2 | "Verifiers MUST NOT consider signatures using RSA keys of less than 1024 bits as valid signatures." |
| 1024 is allowed, 2048 recommended (`DKIM-1024`) | RFC 8301 §3.2 | "Signers MUST use RSA keys of at least 1024 bits for all keys. Signers SHOULD use RSA keys of at least 2048 bits." |
| k=ed25519 keys must decode to 32 bytes | RFC 8463 §4.2 | "The p= value in the key record is the Ed25519 public key encoded in base64. Since the key is 256 bits long, the base64 text is 44 octets long." |

## MTA-STS (RFC 8461) and TLS-RPT (RFC 8460)

| Rule in the code | Section | Literal text |
|---|---|---|
| MTA-STS id is 1-32 letters or digits (`MTASTS-SYNTAX`) | RFC 8461 §3.1 | ABNF: `sts-id = %s"id=" 1*32(ALPHA / DIGIT)` |
| TLS-RPT needs rua (`TLSRPT-SYNTAX`) | RFC 8460 §3 | ABNF: `tlsrpt-rua = %s"rua=" tlsrpt-uri *(*WSP "," *WSP tlsrpt-uri)`, with the note "the tlsrpt-rua record is required." |

## Authentication-Results: RFC 8601

| Rule in the code | Section | Literal text |
|---|---|---|
| Only the receiver's own header should be trusted | §5 | "any MTA conforming to this specification MUST delete any discovered instance of this header field that claims, by virtue of its authentication service identifier, to have been added within its trust boundary but that did not come directly from another trusted MTA." |
| Why the reader cannot rule out every forgery | §7.1 | "A malicious user or agent could forge a header field using the DNS domain of a receiving ADMD as the authserv-id token in the value of the header field and, with the rest of the value, claim that the message was properly authenticated." |

## Fixture domains: RFC 2606

All test and example domains end in `.example`. RFC 2606 §2: "".example" is recommended
for use in documentation or as examples."

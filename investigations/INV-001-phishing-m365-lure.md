# INV-001 — Phishing Investigation: Microsoft 365 Password-Expiry Lure

| Field | Detail |
|---|---|
| Investigation ID | INV-001 |
| Analyst | Yazan Daseh |
| Date | 22 December 2026 |
| Classification | Phishing — credential harvesting lure with malicious-attachment pretext |
| Verdict | **Malicious (phishing)** |
| Confidence | High |
| Tooling | `phish_analyzer.py` (this repository), manual header review |

> **Scope note:** The email investigated here is a **synthetic sample created
> by the analyst for this portfolio project**. It was never sent or received
> in the real world; all domains use the reserved `.example` TLD and all IP
> addresses come from the RFC 5737 documentation ranges. The investigation is
> written and worked exactly as it would be for a real user-reported phish,
> so that the methodology, evidence handling, and reasoning are the substance
> of the exercise.

## 1. Executive summary

A user-reported email claiming to be from the "Microsoft 365 Security Team"
warned that the recipient's password would expire the same day and directed
them to a verification link within two hours, under threat of account
suspension. Analysis shows the message is a credential-harvesting phish with
a secondary malware-delivery pretext. Every authentication mechanism (SPF,
DKIM, DMARC) failed, the visible sender domain is a lookalike of Microsoft's
branding, the call-to-action link's display text impersonates the genuine
Microsoft sign-in page while pointing to the lookalike domain over plain
HTTP, and the attached "invoice" is a double-extension executable
(`Invoice_Q4_2026.pdf.exe`). The analyzer scored the message **200 points —
verdict: Likely phishing**. No part of the message withstands scrutiny as
legitimate Microsoft mail.

## 2. Scope and artifacts

- **Artifact:** `samples/phish_sample.eml` (synthetic sample; see scope note)
- **Analyzer output:** `samples/example_output_phish.md`
- **Subject:** "ACTION REQUIRED: Your Microsoft 365 password expires TODAY"
- **Claimed sender:** "Microsoft 365 Security Team" `<security@micros0ft-verify.example>`
- **Recipient:** `jdoe@recipient-company.example`
- **Attachment:** `Invoice_Q4_2026.pdf.exe`, SHA-256
  `37a314cefecdf644241a6f551f36415584a8639c48a33e505a3fb5bc1ae44cc0`

Out of scope: no endpoint telemetry exists for this sample, so I make no
claim about whether any recipient clicked or executed anything. Response
recommendations in §8 are written for the real-world case.

## 3. Methodology

I followed a standard reported-phish triage flow: (1) preserve and parse the
raw message; (2) run the automated analyzer for headers, authentication,
URLs, and attachments; (3) manually verify each automated finding against
the raw headers and body; (4) test alternative benign explanations against
the evidence; (5) map observed behaviour to MITRE ATT&CK; (6) record a
verdict, confidence, indicators, and response actions.

## 4. Evidence and analysis

### 4.1 Header analysis — nothing aligns

Three independent header fields disagree with the claimed sender:

- **From domain:** `micros0ft-verify.example` — a lookalike ("micros0ft"
  with a zero), not any Microsoft domain.
- **Reply-To:** `support@account-helpdesk.example` — a different domain
  entirely. Replies (and any "I think this is phish" pushback) would be
  routed away from the claimed sender.
- **Return-Path:** `bounce-8841@bulk-sender.example` — a third domain,
  consistent with bulk-mailing infrastructure rather than a corporate tenant.
- **Message-ID domain:** `bulk-sender.example`, matching the Return-Path
  infrastructure, not the From.

The two-hop Received chain originates from an unknown host
(`vps-host77.unknown-hosting.example`, 198.51.100.23) relayed through
`mail.bulk-sender.example` (203.0.113.77). Legitimate Microsoft 365
notifications originate from Microsoft's own infrastructure with aligned
identities throughout; here, the only "Microsoft" element in the headers is
the display name and the lookalike domain string.

### 4.2 Authentication — SPF, DKIM, and DMARC all fail

The `Authentication-Results` header recorded by the receiving server shows:

- **SPF = fail** — the sending IP is not authorised for the claimed domain.
- **DKIM = fail** — the signature did not verify.
- **DMARC = fail** — with the domain's policy at `p=REJECT`.

Any one failure can occur with misconfigured legitimate mail. All three
failing simultaneously, on a message whose From domain is itself a
lookalike, is decisive: the sender is not authorised to send as this
identity, and the message should never have been delivered to an inbox
under the domain's own published policy.

### 4.3 URL analysis — display text lies about the destination

The body contains one call-to-action link. In the HTML part, the anchor's
display text is `https://login.microsoftonline.com` — the genuine Microsoft
sign-in domain — but the `href` actually points to
`hxxp://micros0ft-verify[.]example/verify?account=jdoe`. Three findings
compound here: (1) the display-text/destination mismatch is a deliberate
deception, not a formatting quirk; (2) the destination is the same
lookalike domain as the From address, over (3) plain HTTP, so credentials
entered on the page would transit unencrypted to the operator. The
`account=jdoe` parameter suggests the landing page pre-fills or tracks the
targeted recipient — a hallmark of a credential-harvesting kit. The
plain-text part repeats the lookalike URL bare, so the lure survives even
for clients that strip HTML.

### 4.4 Attachment — an "invoice" that is an executable

The message carries one attachment, `Invoice_Q4_2026.pdf.exe` (97 bytes in
this synthetic sample; a real payload would be larger), MIME type
`application/octet-stream`, SHA-256 as recorded in §2. The double extension
is the classic masquerade: on a Windows system with "hide known extensions"
enabled, the file presents as `Invoice_Q4_2026.pdf`. The attachment is also
narratively inconsistent with the email itself — the lure is a password
expiry, yet the attachment is pretexted as a renewal *invoice*, suggesting
the campaign bolts a generic malware-delivery component onto a
credential-harvesting lure. I did not execute or open the attachment;
hashing and inventory only, per safe-handling practice.

### 4.5 Social-engineering pattern

The message stacks three pressure techniques: authority (security team),
urgency (expires *today*, two-hour deadline), and loss aversion (Outlook,
Teams, and OneDrive "will be suspended"). Genuine Microsoft password-expiry
notifications do not arrive by external email with links of this kind —
expiry is handled in-product at sign-in.

## 5. Alternative hypothesis considered — and ruled out

**Hypothesis: this is legitimate mail sent by a third-party service on
Microsoft's behalf.** This deserved a genuine test, because outsourced
sending is the most common benign explanation for header weirdness:
legitimate bulk senders routinely produce Return-Path domains that differ
from the From domain, and forwarding can break DKIM.

It fails on four counts. First, a contracted sender still sends *from the
real brand domain* — here the From domain itself is the lookalike
`micros0ft-verify.example`. Second, DMARC alignment can be satisfied by
either SPF or DKIM; a legitimate sender passes at least one, whereas all
three mechanisms failed. Third, no legitimate notification flow disguises a
link's destination behind the genuine domain as display text. Fourth,
Microsoft does not attach invoices as double-extension executables to
password-expiry warnings. A weaker variant — a compromised genuine
Microsoft account — is ruled out by the same first point: the sending
identity was never a Microsoft domain to begin with.

## 6. MITRE ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | Personalised (`account=jdoe`) verification link with deceptive display text |
| Phishing: Spearphishing Attachment | T1566.001 | "Invoice" attachment as a secondary delivery vector |
| Masquerading: Double File Extension | T1036.007 | `Invoice_Q4_2026.pdf.exe` |
| User Execution: Malicious File | T1204.002 | Attack design requires the recipient to open the attachment |
| Application Layer Protocol: Web Protocols | T1071.001 | *Potential* — the channel a real payload of this type would typically use for command and control; not observed in this sample |

## 7. Verdict

**Malicious — phishing, high confidence.** The verdict does not rest on any
single indicator: authentication failure, identity misalignment, a lookalike
sending domain, a deceptive credential-harvesting link, and a masqueraded
executable attachment corroborate each other independently. The analyzer's
score (200; band threshold 50) reflects that stacking.

## 8. Recommended response actions

For the real-world equivalent of this report:

1. **Block the indicators** in §9 at the mail gateway and web proxy;
   purge matching messages tenant-wide and confirm zero deliveries opened.
2. **Hunt:** search mail logs for the sender domains, sending IPs, subject,
   and attachment hash across the tenant for the preceding 30 days.
3. **Credential safety:** any user who visited the link resets their
   password from a known-good device, revokes active sessions, and has MFA
   enrolment verified; monitor for impossible-travel sign-ins for 14 days.
4. **Endpoint:** any host that received the attachment is scanned for the
   file hash; a hit escalates to a full incident.
5. **User feedback:** close the loop with the reporter — reporting worked,
   and the two-hour deadline is itself a teachable red flag.

## 9. Indicators of compromise (defanged)

| Type | Indicator |
|---|---|
| Sender domain | `micros0ft-verify[.]example` |
| Reply-To domain | `account-helpdesk[.]example` |
| Return-Path / Message-ID domain | `bulk-sender[.]example` |
| Sending IPs | `203.0.113[.]77`, `198.51.100[.]23` |
| URL | `hxxp://micros0ft-verify[.]example/verify?account=jdoe` |
| Subject | `ACTION REQUIRED: Your Microsoft 365 password expires TODAY` |
| Attachment | `Invoice_Q4_2026.pdf.exe` |
| Attachment SHA-256 | `37a314cefecdf644241a6f551f36415584a8639c48a33e505a3fb5bc1ae44cc0` |

---

*Portfolio investigation INV-001 — Yazan Daseh. Synthetic sample; methodology
and findings are real analysis of that sample. Tooling and samples:
`phish_analyzer.py` and `samples/` in this repository.*

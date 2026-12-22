# Phishing Email Analyzer

A command-line triage tool that parses a raw `.eml` file and produces a
structured phishing analysis report — the same first-pass checks a SOC
analyst performs when a user reports a suspicious email.

**Author:** Yazan Daseh — personal portfolio project, built to practise and
demonstrate SOC Tier 1 phishing triage. All sample emails in this repo are
synthetic, authored for this project, and use non-routable `.example`
domains. Nothing in this repository has been sent to anyone.

## What it does

Given one `.eml` file, the analyzer reports on four areas:

1. **Headers** — From vs. Reply-To and Return-Path domain alignment,
   Message-ID domain alignment, and a summary of the Received chain.
2. **Authentication** — SPF, DKIM, and DMARC results parsed from the
   `Authentication-Results` header.
3. **URLs** — every URL extracted from the plain-text and HTML bodies,
   printed defanged, with heuristic flags: anchor display-text vs. actual
   destination mismatch, IP-literal hosts, punycode (IDN) hosts, known URL
   shorteners, high-abuse TLDs, `@` in the URL authority, and plain HTTP.
4. **Attachments** — filename, MIME type, size, and SHA-256 hash for every
   attachment, with flags for executable/script file types and double
   extensions (e.g. `invoice.pdf.exe`).

Each finding adds points in a transparent scoring model (below), producing
one of three verdict bands. The full point-by-point breakdown is printed in
every report, so the verdict can always be audited back to individual
findings.

## How to run

Requires Python 3.9+. **Standard library only — nothing to install.**

```bash
# Print the report to the console
python3 phish_analyzer.py samples/phish_sample.eml

# Also save Markdown and/or JSON versions
python3 phish_analyzer.py samples/phish_sample.eml \
    --md report.md --json report.json
```

## Scoring model

| Finding | Points |
|---|---|
| SPF, DKIM, or DMARC = `fail` (each) | +25 |
| URL display-text / destination domain mismatch | +25 |
| Executable or script attachment type | +25 |
| Reply-To domain ≠ From domain | +20 |
| IP-literal URL host | +20 |
| Double extension masking an executable (`file.pdf.exe`) | +20 |
| Return-Path domain ≠ From domain | +15 |
| Punycode (IDN) URL host | +15 |
| Known URL shortener | +15 |
| `@` in URL authority | +15 |
| SPF/DKIM/DMARC `softfail`/`neutral` (each) | +10 |
| Message-ID domain ≠ From domain | +10 |
| High-abuse TLD | +10 |
| Double extension (non-executable inner/outer pair) | +10 |
| No Received headers / missing auth result / executable sent as `octet-stream` | +5 each |
| Plain-HTTP URL | +5 |
| 5+ distinct URLs | +5 |

**Verdict bands:** 0–19 *Likely legitimate* · 20–49 *Suspicious* · 50+
*Likely phishing*. Scores are not capped; a message that fails everything
will score well above 50, which is intentional — the breakdown, not the
total, is what an analyst acts on.

## Sample results

| Sample | Score | Verdict | Key findings |
|---|---|---|---|
| `samples/phish_sample.eml` | 200 | Likely phishing | SPF/DKIM/DMARC all fail; Reply-To, Return-Path, and Message-ID domains all differ from the From domain; link display text claims `login.microsoftonline.com` but points to a lookalike domain over plain HTTP; attachment `Invoice_Q4_2026.pdf.exe` (double extension, executable type) |
| `samples/legit_sample.eml` | 0 | Likely legitimate | SPF/DKIM/DMARC all pass; all header domains aligned; single HTTPS URL on the sender's own domain; ordinary PDF invoice attachment |

Full generated reports: `samples/example_output_phish.md` and
`samples/example_output_legit.md`. A worked investigation of the phishing
sample, written as an analyst report, is in
`investigations/INV-001-phishing-m365-lure.md`.

## Limitations

- **Heuristic, not a verdict machine.** Scores support triage prioritisation;
  they do not prove an email is malicious or safe. A well-crafted phish from
  a compromised legitimate account can score near zero.
- **No threat-intelligence lookups.** The tool does not query VirusTotal,
  urlscan.io, or any external service, and makes no network calls. Adding an
  *optional* VirusTotal hash/URL lookup (requiring the user's own API key)
  is a documented extension idea, **not** an implemented feature.
- **No sandbox detonation or content rendering.** Attachments are hashed and
  inventoried, never executed or opened.
- Authentication parsing relies on the receiving server's
  `Authentication-Results` header; if a message lacks one, each mechanism is
  reported as "not present" and scored conservatively (+5 each).
- The registrable-domain comparison uses a last-two-labels approximation,
  which can misjudge multi-part public suffixes (e.g. `co.uk`). Findings
  should be confirmed by an analyst before action.

## Repository layout

```
phish_analyzer.py                  the analyzer (stdlib only)
samples/phish_sample.eml           synthetic phishing sample (M365 lure)
samples/legit_sample.eml           synthetic legitimate sample (vendor invoice)
samples/example_output_phish.md    analyzer output for the phishing sample
samples/example_output_legit.md    analyzer output for the legitimate sample
investigations/INV-001-*.md        written investigation of the phishing sample
```

#!/usr/bin/env python3
"""
phish_analyzer.py — Phishing email triage analyzer (portfolio project)

Parses a single .eml file and produces a structured triage report:
  * Header analysis (From / Reply-To / Return-Path, Received chain, Message-ID)
  * Authentication results (SPF / DKIM / DMARC from Authentication-Results)
  * URL extraction and heuristics (defanged output, display-text mismatch,
    shorteners, IP literals, punycode, suspicious TLDs)
  * Attachment inventory (filename, MIME type, SHA-256, risky-type flags)
  * Transparent point-based risk score with a verdict band

Standard library only. Usage:
    python3 phish_analyzer.py <file.eml> [--json out.json] [--md out.md]

Author: Yazan Daseh — personal portfolio project for SOC analyst skill-building.
Sample emails analysed with this tool are synthetic and created for this project.
"""

import argparse
import base64
import email
import email.policy
import hashlib
import json
import re
import sys
from email.utils import parseaddr
from urllib.parse import urlparse, unquote

# ---------------------------------------------------------------------------
# Heuristic reference data
# ---------------------------------------------------------------------------

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "s.id",
}

# TLDs that appear disproportionately in bulk phishing infrastructure.
# This is a heuristic flag only, not proof of maliciousness.
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "work", "live", "buzz", "gq",
    "cf", "tk", "ml", "ga", "icu", "club", "online", "site", "fun",
}

EXECUTABLE_EXTS = {
    "exe", "scr", "bat", "cmd", "com", "pif", "msi", "vbs", "vbe", "js",
    "jse", "wsf", "wsh", "ps1", "jar", "hta", "lnk", "iso", "img", "dll",
    "reg", "cpl", "inf", "gadget",
}

# Extensions that are benign on their own but dangerous when doubled up
# in front of an executable extension, e.g. "invoice.pdf.exe".
DOUBLE_EXT_INNER = {
    "pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "gif",
    "txt", "zip", "rtf", "csv",
}

URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+", re.IGNORECASE)
HREF_RE = re.compile(r'href\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
ANCHOR_RE = re.compile(
    r'<a[^>]+href\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
TAG_RE = re.compile(r"<[^>]+>")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def domain_of(address: str) -> str:
    """Return the lowercased domain part of an email address or ''."""
    addr = parseaddr(address or "")[1] or (address or "")
    if "@" in addr:
        return addr.rsplit("@", 1)[1].strip().lower().strip(">").strip()
    return ""


def registrable(host: str) -> str:
    """Very small 'registrable domain' approximation: last two labels.
    Good enough for mismatch heuristics on typical corporate domains."""
    host = (host or "").lower().strip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    return ".".join(parts[-2:])


def defang_url(url: str) -> str:
    """Defang a URL so it is safe to paste into reports/tickets."""
    u = url.replace("http", "hxxp", 1) if url.lower().startswith("http") else url
    # Defang the host's dots: split scheme://host from the rest.
    m = re.match(r"(hxxps?://)([^/:\s]+)(.*)", u, re.IGNORECASE | re.DOTALL)
    if m:
        scheme, host, rest = m.groups()
        return f"{scheme}{host.replace('.', '[.]')}{rest}"
    return u.replace(".", "[.]")


def defang_domain(host: str) -> str:
    return (host or "").replace(".", "[.]")


def tld_of(host: str) -> str:
    parts = (host or "").lower().split(".")
    return parts[-1] if parts else ""


# ---------------------------------------------------------------------------
# Section analysers — each returns (findings_dict, [(points, reason), ...])
# ---------------------------------------------------------------------------

def analyse_headers(msg):
    findings = {}
    score = []

    from_hdr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    message_id = msg.get("Message-ID", "")

    from_domain = domain_of(from_hdr)
    findings["from"] = from_hdr
    findings["from_domain"] = from_domain
    findings["reply_to"] = reply_to or "(absent)"
    findings["return_path"] = return_path or "(absent)"
    findings["subject"] = msg.get("Subject", "")
    findings["date"] = msg.get("Date", "")
    findings["message_id"] = message_id or "(absent)"

    if reply_to:
        rt_domain = domain_of(reply_to)
        findings["reply_to_domain"] = rt_domain
        if rt_domain and from_domain and registrable(rt_domain) != registrable(from_domain):
            score.append((20, f"Reply-To domain ({rt_domain}) differs from From domain ({from_domain})"))
    else:
        findings["reply_to_domain"] = ""

    if return_path:
        rp_domain = domain_of(return_path)
        findings["return_path_domain"] = rp_domain
        if rp_domain and from_domain and registrable(rp_domain) != registrable(from_domain):
            score.append((15, f"Return-Path domain ({rp_domain}) differs from From domain ({from_domain})"))
    else:
        findings["return_path_domain"] = ""

    # Received chain
    received = msg.get_all("Received", [])
    findings["received_count"] = len(received)
    findings["received_chain"] = []
    for i, hop in enumerate(received):
        hop_clean = " ".join(str(hop).split())
        findings["received_chain"].append(hop_clean)
        if i == 0:
            findings["top_received"] = hop_clean
    if not received:
        score.append((10, "No Received headers present (unusual for delivered mail)"))

    # Message-ID domain check
    mid_domain = ""
    m = re.search(r"@([^>\s]+)", message_id or "")
    if m:
        mid_domain = m.group(1).lower()
    findings["message_id_domain"] = mid_domain or "(none parsed)"
    if mid_domain and from_domain and registrable(mid_domain) != registrable(from_domain):
        score.append((10, f"Message-ID domain ({mid_domain}) differs from From domain ({from_domain})"))
    elif not mid_domain:
        score.append((5, "Message-ID missing or has no parseable domain"))

    return findings, score


def analyse_auth(msg):
    findings = {"spf": "not present", "dkim": "not present", "dmarc": "not present"}
    score = []
    raw = ""
    for hdr in ("Authentication-Results", "Authentication-results"):
        vals = msg.get_all(hdr, [])
        if vals:
            raw = " ".join(str(v) for v in vals)
            break
    findings["raw"] = raw or "(no Authentication-Results header)"

    def result_for(mechanism):
        m = re.search(rf"\b{mechanism}\s*=\s*(\w+)", raw, re.IGNORECASE)
        return m.group(1).lower() if m else "not present"

    for mech in ("spf", "dkim", "dmarc"):
        res = result_for(mech)
        findings[mech] = res
        if res == "fail":
            score.append((25, f"{mech.upper()} = fail in Authentication-Results"))
        elif res in ("softfail", "neutral"):
            score.append((10, f"{mech.upper()} = {res} in Authentication-Results"))
        elif res == "not present":
            score.append((5, f"No {mech.upper()} result recorded in Authentication-Results"))

    return findings, score


def extract_bodies(msg):
    text_body, html_body = "", ""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            try:
                payload = part.get_content()
            except Exception:
                raw = part.get_payload(decode=True) or b""
                payload = raw.decode(part.get_content_charset() or "utf-8",
                                     errors="replace")
            if ctype == "text/plain" and isinstance(payload, str):
                text_body += payload + "\n"
            elif ctype == "text/html" and isinstance(payload, str):
                html_body += payload + "\n"
    else:
        try:
            payload = msg.get_content()
        except Exception:
            raw = msg.get_payload(decode=True) or b""
            payload = raw.decode(msg.get_content_charset() or "utf-8",
                                 errors="replace")
        if msg.get_content_type() == "text/html":
            html_body = payload if isinstance(payload, str) else ""
        else:
            text_body = payload if isinstance(payload, str) else ""
    return text_body, html_body


def analyse_urls(msg, from_domain):
    text_body, html_body = extract_bodies(msg)
    urls = []          # list of dicts
    score = []
    seen = set()

    raw_urls = set(URL_RE.findall(text_body)) | set(URL_RE.findall(html_body))
    anchors = []
    for href, inner in ANCHOR_RE.findall(html_body):
        anchors.append((href, TAG_RE.sub("", inner).strip()))
        raw_urls.add(href)
    for href in HREF_RE.findall(html_body):
        raw_urls.add(href)

    display_map = {}
    for href, text in anchors:
        if text:
            display_map.setdefault(href, text)

    urls = []
    score = []
    for url in sorted(raw_urls):
        url_clean = url.strip().rstrip(".,);")
        if not url_clean or url_clean.lower().startswith(("mailto:", "cid:")):
            continue
        parsed = urlparse(url_clean)
        host = (parsed.hostname or "").lower()
        flags = []
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            flags.append(("IP-literal host (no domain name)", 20))
        if host.startswith("xn--") or ".xn--" in host:
            flags.append(("Punycode (IDN) host — possible homograph lookalike", 15))
        if registrable(host) in URL_SHORTENERS:
            flags.append(("Known URL shortener — real destination hidden", 15))
        tld = tld_of(host)
        if tld in SUSPICIOUS_TLDS:
            flags.append((f"High-abuse TLD (.{tld})", 10))
        authority = url_clean.split("://", 1)[-1].split("/", 1)[0]
        if "@" in authority:
            flags.append(("'@' in URL authority — browser ignores text before it", 15))
        if parsed.scheme.lower() == "http":
            flags.append(("Plain HTTP (no TLS)", 5))
        # Lookalike / brand-impersonation hint: host is edit-distance-close
        # to, but not equal to, a well-known brand string in the From domain.
        display = display_map.get(url, "") or display_map.get(url_clean, "")
        mismatch = False
        if display:
            disp_urls = URL_RE.findall(display)
            disp_hosts = []
            for du in disp_urls:
                dh = (urlparse(du).hostname or "").lower()
                if dh:
                    disp_hosts.append(dh)
            bare = display.strip()
            if re.match(r"^(https?://)?[\w.-]+\.[a-z]{2,}(/\S*)?$", bare, re.I):
                dh = (urlparse(bare if "://" in bare else "http://" + bare).hostname or "").lower()
                if dh:
                    disp_hosts.append(dh)
            for dh in disp_hosts:
                if dh and host and registrable(dh) != registrable(host):
                    mismatch = True
                    flags.append((f"Display text points to {dh} but link goes to {host}", 25))
                    break
        for text_flag, pts in flags:
            score.append((pts, f"URL {defang_url(url_clean)}: {text_flag}"))
        urls.append({
            "url": url_clean,
            "defanged": defang_url(url_clean),
            "host": host,
            "display_text": display,
            "display_mismatch": mismatch,
            "flags": [f for f, _ in flags],
        })

    findings = {"count": len(urls), "urls": urls}
    if len(urls) >= 5:
        score.append((5, f"High URL count ({len(urls)} distinct URLs)"))
    return findings, score


def analyse_attachments(msg):
    attachments = []
    score = []
    for part in msg.walk():
        disp = part.get_content_disposition()
        filename = part.get_filename()
        if disp != "attachment" and not filename:
            continue
        if filename is None:
            continue
        raw = part.get_payload(decode=True) or b""
        sha256 = hashlib.sha256(raw).hexdigest()
        flags = []
        lower = filename.lower()
        parts = lower.rsplit(".", 2)
        ext = lower.rsplit(".", 1)[-1] if "." in lower else ""
        if ext in EXECUTABLE_EXTS:
            flags.append((f"Executable/script file type (.{ext})", 25))
        if len(parts) == 3 and parts[1] in DOUBLE_EXT_INNER and parts[2] in EXECUTABLE_EXTS:
            flags.append((f"Double extension ({filename}) — inner '.{parts[1]}' masks a '.{parts[2]}' file", 20))
        elif len(parts) == 3 and parts[2] in DOUBLE_EXT_INNER:
            flags.append((f"Double extension ({filename})", 10))
        ctype = part.get_content_type()
        if ext in EXECUTABLE_EXTS and ctype in ("application/octet-stream",):
            flags.append(("Executable content sent as generic octet-stream", 5))
        for text_flag, pts in flags:
            score.append((pts, f"Attachment '{filename}': {text_flag}"))
        attachments.append({
            "filename": filename,
            "mime_type": ctype,
            "size_bytes": len(raw),
            "sha256": sha256,
            "flags": [f for f, _ in flags],
        })
    return {"count": len(attachments), "attachments": attachments}, score


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------

def verdict_for(total):
    if total >= 50:
        return "Likely phishing"
    if total >= 20:
        return "Suspicious"
    return "Likely legitimate"


def build_report(path):
    with open(path, "rb") as fh:
        msg = email.message_from_binary_file(fh, policy=email.policy.default)

    header_f, header_s = analyse_headers(msg)
    auth_f, auth_s = analyse_auth(msg)
    url_f, url_s = analyse_urls(msg, header_f.get("from_domain", ""))
    att_f, att_s = analyse_attachments(msg)

    scored = (
        [("Headers", p, r) for p, r in header_s]
        + [("Authentication", p, r) for p, r in auth_s]
        + [("URLs", p, r) for p, r in url_s]
        + [("Attachments", p, r) for p, r in att_s]
    )
    total = sum(p for _, p, _ in scored)

    return {
        "file": path,
        "subject": header_f["subject"],
        "from": header_f["from"],
        "date": header_f["date"],
        "headers": header_f,
        "authentication": auth_f,
        "urls": url_f,
        "attachments": att_f,
        "scoring": [{"section": s, "points": p, "reason": r} for s, p, r in scored if p],
        "total_score": total,
        "verdict": verdict_for(total),
    }


def render_markdown(rep):
    h, a, u, at = rep["headers"], rep["authentication"], rep["urls"], rep["attachments"]
    lines = []
    lines.append(f"# Phishing Triage Report — {rep['file']}")
    lines.append("")
    lines.append(f"**Verdict: {rep['verdict']}**  |  **Risk score: {rep['total_score']}**")
    lines.append("")
    lines.append("## Message summary")
    lines.append(f"- From: {rep['from']}")
    lines.append(f"- Subject: {rep['subject']}")
    lines.append(f"- Date: {rep['date']}")
    lines.append(f"- Message-ID: {h['message_id']}")
    lines.append("")
    lines.append("## Header analysis")
    lines.append(f"- From domain: `{h['from_domain'] or '(none)'}`")
    lines.append(f"- Reply-To: {h['reply_to']} (domain: `{h['reply_to_domain'] or '—'}`)")
    lines.append(f"- Return-Path: {h['return_path']} (domain: `{h['return_path_domain'] or '—'}`)")
    lines.append(f"- Message-ID domain: `{h['message_id_domain']}`")
    lines.append(f"- Received hops: {h['received_count']}")
    for i, hop in enumerate(h["received_chain"]):
        lines.append(f"  {i + 1}. {hop}")
    lines.append("")
    lines.append("## Authentication results")
    lines.append(f"- SPF: **{a['spf']}**")
    lines.append(f"- DKIM: **{a['dkim']}**")
    lines.append(f"- DMARC: **{a['dmarc']}**")
    lines.append(f"- Raw: `{a['raw']}`")
    lines.append("")
    lines.append(f"## URLs ({u['count']} distinct)")
    if not u["urls"]:
        lines.append("- None found.")
    for entry in u["urls"]:
        lines.append(f"- {entry['defanged']}")
        if entry["display_text"]:
            lines.append(f"  - Display text: \"{entry['display_text']}\"")
        for f in entry["flags"]:
            lines.append(f"  - ⚠ {f}")
    lines.append("")
    lines.append(f"## Attachments ({at['count']})")
    if not at["attachments"]:
        lines.append("- None.")
    for att in at["attachments"]:
        lines.append(f"- **{att['filename']}** — {att['mime_type']}, {att['size_bytes']} bytes")
        lines.append(f"  - SHA-256: `{att['sha256']}`")
        for f in att["flags"]:
            lines.append(f"  - ⚠ {f}")
    lines.append("")
    lines.append("## Scoring breakdown")
    if not rep["scoring"]:
        lines.append("- No findings scored points.")
    for item in rep["scoring"]:
        lines.append(f"- [{item['section']}] +{item['points']} — {item['reason']}")
    lines.append("")
    lines.append(f"**Total: {rep['total_score']} → {rep['verdict']}**")
    lines.append("")
    lines.append("Verdict bands: 0–19 Likely legitimate · 20–49 Suspicious · 50+ Likely phishing")
    lines.append("")
    lines.append("_Generated by phish_analyzer.py (portfolio project by Yazan Daseh). "
                 "Heuristic triage aid only — not a substitute for sandbox detonation or threat-intel lookups._")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Phishing email triage analyzer")
    ap.add_argument("eml", help="Path to the .eml file to analyse")
    ap.add_argument("--md", help="Also write the report as Markdown to this path")
    ap.add_argument("--json", help="Also write the report as JSON to this path")
    args = ap.parse_args(argv)

    rep = build_report(args.eml)
    md = render_markdown(rep)
    print(md)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(md)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())

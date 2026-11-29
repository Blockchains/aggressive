#!/usr/bin/env python3
"""Merge category fragments into one deduplicated, prioritised report."""
import json, os, pathlib, datetime, hashlib

DOMAIN = (os.environ.get("DOMAIN") or "").strip()
frags = list(pathlib.Path("fragments").rglob("*.json")) if pathlib.Path("fragments").exists() else list(pathlib.Path("out").glob("*.json"))
frags = [p for p in frags if p.name != "report.json"]
findings, tools, skipped = [], [], []
for p in frags:
    try:
        d = json.loads(p.read_text())
    except Exception:
        continue
    findings.extend(d.get("findings") or [])
    tools.extend(d.get("tools") or [])
    skipped.extend(d.get("skipped") or [])

RANK = {"crit": 0, "high": 1, "med": 2, "low": 3, "info": 4}
def key(f):
    return (f.get("title") or "").strip().lower()
dedup = []
seen = set()
for f in findings:
    k = key(f)
    if not k or k in seen:
        continue
    seen.add(k)
    dedup.append(f)
dedup.sort(key=lambda f: RANK.get((f.get("sev") or "info").lower(), 5))

FIXES = {
    "hsts": ("Set HTTP Strict Transport Security", "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"),
    "content-security-policy": ("Set a Content-Security-Policy", "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"),
    "dmarc": ("Publish or raise DMARC", "v=DMARC1; p=quarantine; rua=mailto:dmarc@" + (DOMAIN or "example.com")),
    "spf": ("Publish an SPF record", "v=spf1 include:YOUR-MAIL-HOST -all"),
    "certificate": ("Renew the certificate", "Issue a new certificate and enable automated renewal."),
    "tls 1.0": ("Disable TLS 1.0 and 1.1", "ssl_protocols TLSv1.2 TLSv1.3;"),
}
for f in dedup:
    title = (f.get("title") or "").lower()
    for k, (t, snip) in FIXES.items():
        if k in title:
            f["fix"] = t
            f["snippet"] = snip
            break
    f.setdefault("fix", "Review the evidence and apply the vendor or standard hardening guidance.")
    f.setdefault("snippet", "")

report = {
    "domain": DOMAIN,
    "generated": datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
    "tool_runs": len(tools),
    "skipped": skipped,
    "findings": dedup,
}
path = pathlib.Path("out")
path.mkdir(exist_ok=True)
(path / "report.json").write_text(json.dumps(report, indent=2))
lines = [f"# Aggressive.ai full scan — {DOMAIN}", "", f"Generated {report['generated']}.", "This is a posture report, not a penetration test, not exploit validation, and not a guarantee of safety.", "", f"Tools recorded: {len(tools)}. Skipped: {len(skipped)}. Findings: {len(dedup)}.", "", "## Findings"]
for i, f in enumerate(dedup, 1):
    lines += ["", f"### {i}. [{(f.get('sev') or 'info')}] {f.get('title')}", f.get("fix") or "", ""]
    if f.get("snippet"):
        lines += ["```", f["snippet"], "```"]
    if f.get("evidence"):
        lines += [f"Evidence: {f['evidence']}"]
lines += ["", "## Skipped tools"]
for s in skipped:
    lines.append(f"- {s.get('name') or s.get('id')}: {s.get('reason')}")
(path / "report.md").write_text("\n".join(lines) + "\n")
print("merged", len(dedup), "findings,", len(skipped), "skips")

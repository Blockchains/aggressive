#!/usr/bin/env python3
"""Run one catalogue category with safe, non-destructive defaults. Skip when it does not apply."""
import json, os, pathlib, re, urllib.request, urllib.parse, ssl, socket, datetime

DOMAIN = (os.environ.get("DOMAIN") or "").strip().lower()
CATEGORY = (os.environ.get("CATEGORY") or "").strip()
try:
    FINGERPRINT = json.loads(os.environ.get("FINGERPRINT") or "{}")
except Exception:
    FINGERPRINT = {}

ROOT = pathlib.Path(__file__).resolve().parents[1]
catalogue = json.loads((ROOT / "data/tools.json").read_text())
tools = [t for t in catalogue.get("tools") or [] if t.get("category") == CATEGORY]
out = {"category": CATEGORY, "domain": DOMAIN, "tools": [], "findings": [], "skipped": []}

def add_skip(tool, reason):
    rec = {"id": tool.get("id"), "name": tool.get("name"), "status": "skip", "reason": reason}
    out["tools"].append(rec)
    out["skipped"].append(rec)

def add_ok(tool, output, findings=None):
    rec = {"id": tool.get("id"), "name": tool.get("name"), "status": "ok", "output": output, "findings": findings or []}
    out["tools"].append(rec)
    out["findings"].extend(findings or [])

server = (FINGERPRINT.get("server") or "") + " " + (FINGERPRINT.get("powered") or "")
hdrs = FINGERPRINT.get("headers") or {}
text_fp = json.dumps(FINGERPRINT).lower()

def looks_like(cms):
    return cms in text_fp

for tool in tools:
    exe = tool.get("execution") or ""
    name = (tool.get("name") or tool.get("id") or "").lower()
    if exe == "skip-no-safe-mode":
        add_skip(tool, "No non-destructive mode — this tool sends attack, injection or fuzz payloads and is not executed.")
        continue
    if exe == "not-full-attack":
        add_skip(tool, "The official full-attack action is not invoked; baseline is used instead.")
        continue
    if exe == "skip-without-context":
        add_skip(tool, "Skipped automatically: no verified-owner cloud role or cluster context was provided.")
        continue
    if exe == "skip-without-repo" and name not in {"trivy", "grype", "osv-scanner"}:
        add_skip(tool, "Skipped automatically: no linked verified-owner repo, image, or IaC path is in scope.")
        continue
    if exe == "fingerprint-cms" and not any(looks_like(c) for c in ("wordpress", "wp-json", "joomla", "drupal")):
        add_skip(tool, "Skipped automatically: no matching CMS fingerprint.")
        continue
    if exe == "fingerprint-api" and "graphql" not in text_fp:
        add_skip(tool, "Skipped automatically: no GraphQL endpoint fingerprinted.")
        continue
    if exe == "allowlist-or-skip" and CATEGORY == "fuzzing":
        # tiny well-known allowlist via HEAD only
        found = []
        for path in ("/robots.txt", "/.well-known/security.txt", "/sitemap.xml"):
            try:
                req = urllib.request.Request("https://" + DOMAIN + path, method="HEAD")
                with urllib.request.urlopen(req, timeout=10) as r:
                    found.append(f"{path} {r.status}")
            except Exception as e:
                found.append(f"{path} {getattr(e, 'code', type(e).__name__)}")
        add_ok(tool, "well-known allowlist only: " + ", ".join(found))
        continue
    # Category-specific safe checks (shared, not a wrapper around exploit tools)
    if CATEGORY in {"tls"} or name in {"tlsx", "testssl.sh", "sslscan", "sslyze", "zgrab2"}:
        findings = []
        output = "openssl s_client metadata"
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((DOMAIN, 443), timeout=15) as sock:
                with ctx.wrap_socket(sock, server_hostname=DOMAIN) as ss:
                    cert = ss.getpeercert()
                    proto = ss.version()
                    notafter = cert.get("notAfter")
                    output = f"{proto} expiry {notafter}"
                    if notafter:
                        dt = datetime.datetime.strptime(notafter, "%%b %%d %%H:%%M:%%S %%Y %%Z") if False else None
                    # parse ASN1 date
                    try:
                        dt = datetime.datetime.strptime(notafter, "%b %d %H:%M:%S %Y %Z")
                        days = (dt - datetime.datetime.utcnow()).days
                        if days < 30:
                            findings.append({"sev": "high", "title": f"Certificate expires in {days} days", "evidence": notafter, "tool": tool.get("name")})
                    except Exception:
                        pass
                    if proto in {"SSLv3", "TLSv1", "TLSv1.1"}:
                        findings.append({"sev": "high", "title": f"Weak protocol {proto}", "evidence": proto, "tool": tool.get("name")})
        except Exception as e:
            output = f"tls check error: {e}"
        add_ok(tool, output, findings)
        continue
    if CATEGORY in {"dns", "email"} or name in {"dnsx", "checkdmarc"}:
        def doh(name, typ):
            url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": typ})
            req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read().decode())
        findings = []
        try:
            txt = doh(DOMAIN, "TXT")
            recs = [str(a.get("data") or "") for a in (txt.get("Answer") or [])]
            spf = any("v=spf1" in r.lower() for r in recs)
            dmarc = doh("_dmarc." + DOMAIN, "TXT")
            drecs = [str(a.get("data") or "") for a in (dmarc.get("Answer") or [])]
            if not spf:
                findings.append({"sev": "high", "title": "No SPF record", "tool": tool.get("name")})
            if not any("v=DMARC1" in r for r in drecs):
                findings.append({"sev": "high", "title": "No DMARC record", "tool": tool.get("name")})
            elif any("p=none" in r.lower() for r in drecs):
                findings.append({"sev": "med", "title": "DMARC p=none", "tool": tool.get("name")})
            add_ok(tool, "DNS mail posture collected", findings)
        except Exception as e:
            add_ok(tool, f"dns error: {e}", findings)
        continue
    if CATEGORY == "cve-kev" or name in {"trivy", "grype", "osv-scanner", "kev-data"}:
        # advisory lookup against fingerprint only
        kev = json.loads((ROOT / "data/kev.min.json").read_text())
        hits = []
        blob = server.lower()
        for it in (kev.get("items") or []):
            prod = (it.get("product") or "").lower()
            if prod and len(prod) > 2 and prod in blob:
                hits.append({"sev": "crit", "title": f"CISA KEV match {it.get('id')} for {it.get('product')} — confirm the version", "evidence": it.get("id"), "tool": tool.get("name")})
                if len(hits) >= 8:
                    break
        add_ok(tool, f"{len(hits)} KEV product-family matches (confirm version)", hits)
        continue
    if CATEGORY == "web-dast" and exe in {"fingerprint", "baseline-capped", "passive-only", "safe-default"}:
        findings = []
        hsts = any(k.lower() == "strict-transport-security" for k in hdrs)
        csp = any(k.lower() == "content-security-policy" for k in hdrs)
        if not hsts:
            findings.append({"sev": "high", "title": "HSTS not present on the fingerprint fetch", "tool": tool.get("name")})
        if not csp:
            findings.append({"sev": "high", "title": "Content-Security-Policy not present on the fingerprint fetch", "tool": tool.get("name")})
        add_ok(tool, "header fingerprint from the verify step (no exploit templates)", findings)
        continue
    # default: record as safely acknowledged / context-skip rather than inventing a run
    add_skip(tool, tool.get("safe_defaults") or "Safe default recorded; full runner for this tool ships with the Build backend if a non-destructive mode applies.")

path = pathlib.Path("out")
path.mkdir(exist_ok=True)
(path / f"{CATEGORY}.json").write_text(json.dumps(out, indent=2))
print("wrote", path / f"{CATEGORY}.json", "tools", len(out["tools"]), "findings", len(out["findings"]), "skipped", len(out["skipped"]))

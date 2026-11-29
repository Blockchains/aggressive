#!/usr/bin/env python3
"""Run one catalogue category with safe, non-destructive defaults. Skip when it does not apply.

Gated Advanced Pentest tools (tier=pentest, gated, requires_authorization) are always skipped here.
They are never auto-executed. Do not add exploit, injection, or smuggling invocations to this runner.
"""
import json, os, pathlib, re, urllib.request, urllib.parse, ssl, socket, datetime, shutil, subprocess

DOMAIN = (os.environ.get("DOMAIN") or "").strip().lower()
CATEGORY = (os.environ.get("CATEGORY") or "").strip()
try:
    FINGERPRINT = json.loads(os.environ.get("FINGERPRINT") or "{}")
except Exception:
    FINGERPRINT = {}

Path = pathlib.Path
ROOT = Path(__file__).resolve().parents[1]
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

def looks_wordpress():
    blob = text_fp
    keys = ("wordpress", "wp-json", "wp-content", "wp-includes", "wp-login", "wpscan", "x-powered-by: wp")
    if any(k in blob for k in keys):
        return True
    # header names already lowercased in fingerprint
    powered = str(FINGERPRINT.get("powered") or "").lower()
    server = str(FINGERPRINT.get("server") or "").lower()
    return "wordpress" in powered or "wp " in powered or "wordpress" in server

def run_tool(cmd, timeout=480):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        stdout = (proc.stdout or "")[-4000:]
        stderr = (proc.stderr or "")[-2000:]
        return proc.returncode, stdout, stderr
    except FileNotFoundError:
        return 127, "", "executable not found"
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or "") if isinstance(e.stdout, str) else (e.stdout or b"").decode("utf-8", "replace")
        return 124, out[-4000:], "timed out"


def is_pentest_gated(tool):
    """Exploit-validation tools never run on the automatic full-scan path."""
    if tool.get("gated") is True:
        return True
    if tool.get("requires_authorization") is True:
        return True
    if tool.get("tier") == "pentest":
        return True
    if tool.get("auto_execute") is False and tool.get("execution") == "skip-no-safe-mode":
        return True
    return False


for tool in tools:
    exe = tool.get("execution") or ""
    name = (tool.get("name") or tool.get("id") or "").lower()
    if is_pentest_gated(tool):
        add_skip(tool, "Gated Advanced Pentest tool. Requires a signed scope-and-authorization agreement. Never executed by the automatic full scan.")
        continue
    if exe in {"orchestration-not-auto", "alerting-not-auto", "platform-not-auto"} or tool.get("auto_execute") is False:
        add_skip(tool, "Catalogued for a permissioned self-hosted deployment (orchestration, alerting, or vulnerability management). Never auto-executed by the automatic full scan.")
        continue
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

    if exe == "nikto-safe":
        nikto = shutil.which("nikto") or (Path("vendor/nikto/program/nikto.pl") if Path("vendor/nikto/program/nikto.pl").exists() else None)
        if not nikto:
            add_skip(tool, "Nikto is not installed on this runner.")
            continue
        outp = Path("out") / "nikto.json"
        cmd = [str(nikto), "-h", "https://" + DOMAIN, "-nointeractive", "-nolookup",
               "-Pause", "1", "-maxtime", "8m", "-Tuning", "x4689",
               "-Format", "json", "-output", str(outp)]
        # never add -mutate
        code, stdout, stderr = run_tool(cmd, timeout=540)
        findings = []
        if outp.exists():
            try:
                raw = json.loads(outp.read_text())
                items = raw if isinstance(raw, list) else raw.get("vulnerabilities") or raw.get("items") or []
                if isinstance(raw, dict) and not items:
                    items = (raw.get("details") or {}).get("vulnerabilities") or raw.get("findings") or []
                for it in items[:30]:
                    if not isinstance(it, dict):
                        continue
                    msg = it.get("msg") or it.get("message") or it.get("title") or it.get("advisory") or str(it)[:200]
                    findings.append({"sev": "med", "title": str(msg)[:200], "evidence": str(it.get("url") or it.get("uri") or "")[:300], "tool": "nikto"})
            except Exception as e:
                findings.append({"sev": "info", "title": "Nikto finished but the JSON report could not be parsed", "evidence": str(e), "tool": "nikto"})
        add_ok(tool, f"nikto exit {code} (no mutate; tuning x4689; paused). {len(findings)} items.", findings)
        continue

    if exe == "wpscan-enum":
        if not looks_wordpress() and not any(looks_like(c) for c in ("wordpress", "wp-json", "wp-content", "wp-includes", "wp-login")):
            add_skip(tool, "Skipped automatically: no WordPress fingerprint.")
            continue
        wps = shutil.which("wpscan")
        if not wps:
            add_skip(tool, "WPScan is not installed on this runner.")
            continue
        outp = Path("out") / "wpscan.json"
        cmd = [wps, "--url", "https://" + DOMAIN, "--no-update",
               "--throttle", "500", "--max-threads", "2",
               "--request-timeout", "20", "--connect-timeout", "10",
               "--plugins-detection", "passive",
               "--enumerate", "p,t,cb",
               "--format", "json", "--output", str(outp)]
        token = (os.environ.get("WPSCAN_API_TOKEN") or "").strip()
        if token:
            cmd.extend(["--api-token", token])
        # never add --passwords, -P, --username brute-force flags
        code, stdout, stderr = run_tool(cmd, timeout=540)
        findings = []
        if outp.exists():
            try:
                raw = json.loads(outp.read_text())
                ver = (raw.get("version") or {})
                if isinstance(ver, dict) and ver.get("number"):
                    findings.append({"sev": "info", "title": "WordPress version " + str(ver.get("number")), "tool": "wpscan"})
                for kind in ("plugins", "themes"):
                    bucket = raw.get(kind) or {}
                    if isinstance(bucket, dict):
                        for slug, meta in list(bucket.items())[:25]:
                            title = f"WordPress {kind[:-1]} enumerated: {slug}"
                            findings.append({"sev": "info", "title": title[:200], "tool": "wpscan"})
                            vulns = (meta or {}).get("vulnerabilities") or []
                            for v in vulns[:5]:
                                findings.append({"sev": "high", "title": f"{slug}: {v.get('title') or v.get('fixed_in') or 'vulnerability'}", "evidence": str(v.get("references") or "")[:300], "tool": "wpscan"})
            except Exception as e:
                findings.append({"sev": "info", "title": "WPScan finished but the JSON report could not be parsed", "evidence": str(e), "tool": "wpscan"})
        add_ok(tool, f"wpscan enum exit {code} (no password attacks). {len(findings)} items.", findings)
        continue

    if exe == "dirsearch-common":
        ds = shutil.which("dirsearch")
        py_mod = None
        wordlist = str((ROOT / "data/dirsearch-common.txt").resolve())
        if not Path(wordlist).exists():
            add_skip(tool, "Common wordlist data/dirsearch-common.txt is missing.")
            continue
        outp = Path("out") / "dirsearch.json"
        if ds:
            cmd = [ds, "-u", "https://" + DOMAIN, "-e", ",", "-t", "4",
                   "--delay", "0.4", "--max-rate", "20", "--max-time", "480",
                   "-w", wordlist, "--format", "json", "-o", str(outp),
                   "--exclude-status", "429,500,502,503"]
        else:
            cmd = ["python3", "-m", "dirsearch", "-u", "https://" + DOMAIN, "-e", ",", "-t", "4",
                   "--delay", "0.4", "--max-rate", "20", "--max-time", "480",
                   "-w", wordlist, "--format", "json", "-o", str(outp),
                   "--exclude-status", "429,500,502,503"]
        code, stdout, stderr = run_tool(cmd, timeout=540)
        if code == 127:
            add_skip(tool, "dirsearch is not installed on this runner.")
            continue
        findings = []
        if outp.exists():
            try:
                raw = json.loads(outp.read_text())
                results = raw.get("results") or raw.get("entries") or raw
                if isinstance(results, dict):
                    results = results.get("urls") or results.get("found") or []
                if isinstance(results, list):
                    for it in results[:40]:
                        if isinstance(it, dict):
                            url = it.get("url") or it.get("path") or ""
                            status = it.get("status") or it.get("status_code") or ""
                            findings.append({"sev": "info", "title": f"Path found {status} {url}".strip(), "evidence": str(url)[:300], "tool": "dirsearch"})
            except Exception as e:
                findings.append({"sev": "info", "title": "dirsearch finished but the JSON report could not be parsed", "evidence": str(e), "tool": "dirsearch"})
        add_ok(tool, f"dirsearch exit {code} (4 threads, delayed, common wordlist). {len(findings)} paths.", findings)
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

    if exe == "first-party":
        from detectors import run_detector
        findings, output = run_detector(tool.get("id"), DOMAIN, FINGERPRINT)
        add_ok(tool, output, findings)
        continue
    if exe == "git-detect-only":
        add_skip(tool, "The git-dumper checkout is not executed. Exposed .git detection is performed by aggressive-exposure.")
        continue
    if exe == "jwt-decode-only":
        from detectors import run_detector
        findings, output = run_detector("aggressive-jwt-decode", DOMAIN, FINGERPRINT)
        jwt = shutil.which("jwt_tool") or (Path("vendor/jwt_tool/jwt_tool.py") if Path("vendor/jwt_tool/jwt_tool.py").exists() else None)
        extra = " jwt_tool binary present." if jwt else " jwt_tool not installed; first-party decode used."
        add_ok(tool, output + extra, findings)
        continue
    if exe == "ssh-audit-safe":
        exe_path = shutil.which("ssh-audit")
        if not exe_path:
            add_skip(tool, "ssh-audit is not installed on this runner.")
            continue
        code, stdout, stderr = run_tool([exe_path, "-j", "-n", DOMAIN], timeout=90)
        findings = []
        try:
            data = json.loads(stdout or "[]")
            recs = data if isinstance(data, list) else [data]
            for rec in recs[:1]:
                for item in (rec.get("cvss") or rec.get("recs") or rec.get("recommendations") or []):
                    if isinstance(item, dict):
                        findings.append({"sev": "medium", "title": str(item.get("desc") or item.get("text") or item)[:200], "tool": "ssh-audit"})
                    elif isinstance(item, str):
                        findings.append({"sev": "medium", "title": item[:200], "tool": "ssh-audit"})
                for lvl, key in (("high", "fail"), ("medium", "warn"), ("info", "info")):
                    for it in rec.get(key) or []:
                        title = it if isinstance(it, str) else str(it)[:200]
                        findings.append({"sev": lvl if lvl != "medium" else "med", "title": f"ssh-audit {key}: {title}", "tool": "ssh-audit"})
        except Exception:
            if stdout.strip():
                findings.append({"sev": "info", "title": "ssh-audit completed (unparsed JSON)", "evidence": stdout[:300], "tool": "ssh-audit"})
        add_ok(tool, f"ssh-audit exit {code}", findings)
        continue
    if exe == "dnsrecon-std-axfr":
        exe_path = shutil.which("dnsrecon") or shutil.which("dnsrecon.py")
        if not exe_path:
            from detectors import run_detector
            findings, output = run_detector("aggressive-axfr", DOMAIN, FINGERPRINT)
            add_ok(tool, "dnsrecon not installed; first-party AXFR used. " + output, findings)
            continue
        outp = Path("out") / "dnsrecon.json"
        code, stdout, stderr = run_tool([exe_path, "-d", DOMAIN, "-t", "std,axfr", "-j", str(outp)], timeout=180)
        findings = []
        if outp.exists():
            try:
                raw = json.loads(outp.read_text())
                items = raw if isinstance(raw, list) else raw.get("records") or []
                axfr = [it for it in items if isinstance(it, dict) and "axfr" in json.dumps(it).lower()]
                if axfr:
                    findings.append({"sev": "high", "title": "dnsrecon reported a zone transfer", "evidence": "Record list omitted from the log.", "tool": "dnsrecon"})
                findings.append({"sev": "info", "title": f"dnsrecon returned {len(items)} records", "tool": "dnsrecon"})
            except Exception as e:
                findings.append({"sev": "info", "title": "dnsrecon finished but JSON could not be parsed", "evidence": str(e), "tool": "dnsrecon"})
        add_ok(tool, f"dnsrecon exit {code}", findings)
        continue
    if exe == "s3-derived-names":
        exe_path = shutil.which("s3scanner") or shutil.which("S3Scanner")
        labels = [DOMAIN.replace(".", "-"), DOMAIN.split(".")[0], DOMAIN.replace(".", "")]
        if not exe_path:
            add_skip(tool, "S3Scanner is not installed on this runner.")
            continue
        findings = []
        for name in labels[:3]:
            code, stdout, stderr = run_tool([exe_path, "scan", "-b", name], timeout=60)
            low = (stdout + stderr).lower()
            if "public" in low or "readable" in low or "open" in low:
                findings.append({"sev": "high", "title": f"Possible public bucket name {name}", "evidence": stdout[:200], "tool": "s3scanner"})
        add_ok(tool, f"Checked {len(labels[:3])} domain-derived bucket names.", findings)
        continue
    if exe == "cloud-enum-keyword":
        exe_path = shutil.which("cloud_enum") or (Path("vendor/cloud_enum/cloud_enum.py") if Path("vendor/cloud_enum/cloud_enum.py").exists() else None)
        if not exe_path:
            add_skip(tool, "cloud_enum is not installed on this runner.")
            continue
        kw = DOMAIN.split(".")[0]
        cmd = [str(exe_path), "-k", kw, "-t", "8"]
        code, stdout, stderr = run_tool(cmd, timeout=180)
        findings = []
        for line in (stdout or "").splitlines():
            if any(s in line.lower() for s in ("open", "public", "found", "http")):
                findings.append({"sev": "medium", "title": "cloud_enum hit", "evidence": line[:200], "tool": "cloud_enum"})
                if len(findings) >= 15:
                    break
        add_ok(tool, f"cloud_enum exit {code} keyword={kw}", findings)
        continue
    if exe == "retire-js":
        exe_path = shutil.which("retire")
        if not exe_path:
            add_skip(tool, "retire.js is not installed on this runner.")
            continue
        # Homepage only: retire against a saved copy would need a JS path; try URL if supported.
        code, stdout, stderr = run_tool([exe_path, "--jsurl", "https://" + DOMAIN, "--outputformat", "json"], timeout=90)
        findings = []
        try:
            raw = json.loads(stdout or "[]")
            items = raw if isinstance(raw, list) else raw.get("data") or raw.get("results") or []
            for it in items[:20]:
                findings.append({"sev": "medium", "title": str(it)[:200], "tool": "retire.js"})
        except Exception:
            if stdout.strip():
                findings.append({"sev": "info", "title": "retire.js completed", "evidence": stdout[:300], "tool": "retire.js"})
        add_ok(tool, f"retire.js exit {code}", findings)
        continue
    if exe == "sourcemap-if-found":
        # Fetch homepage, look for sourceMappingURL, report presence. Do not dump sources into logs.
        import urllib.request, ssl, re as _re
        ctx = ssl.create_default_context()
        found = []
        try:
            req = urllib.request.Request("https://" + DOMAIN, headers={"User-Agent": "Aggressive.ai-verified-scan/1.0"})
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                html = resp.read(200000).decode("utf-8", "replace")
            for m in _re.findall(r"""sourceMappingURL=\s*(\S+)""", html):
                found.append(m.rstrip("*/ ").strip())
            for m in _re.findall(r"""src=["']([^"']+\.js)["']""", html):
                # only same-host script tags noted, not fetched in full here
                found.append("script:" + m[:120])
        except Exception as e:
            add_ok(tool, f"homepage fetch failed: {e}", [])
            continue
        findings = []
        maps = [f for f in found if not f.startswith("script:")]
        if maps:
            findings.append({"sev": "medium", "title": "JavaScript sourceMappingURL observed", "evidence": ", ".join(maps[:5]), "tool": "sourcemapper"})
        add_ok(tool, f"maps={len(maps)} scripts_mentioned={len(found)-len(maps)}", findings)
        continue
    if exe == "screenshot-one":
        exe_path = shutil.which("gowitness")
        if not exe_path:
            add_skip(tool, "gowitness is not installed on this runner.")
            continue
        outdir = Path("out") / "shots"
        outdir.mkdir(parents=True, exist_ok=True)
        code, stdout, stderr = run_tool([exe_path, "single", "https://" + DOMAIN, "--screenshot-path", str(outdir), "--disable-db", "--timeout", "20"], timeout=60)
        n = len(list(outdir.glob("*")))
        add_ok(tool, f"gowitness exit {code}; {n} screenshot file(s) stored as an artifact (not printed).", [])
        continue
    if exe == "harvester-passive":
        exe_path = shutil.which("theHarvester") or shutil.which("theHarvester.py")
        if not exe_path:
            add_skip(tool, "theHarvester is not installed on this runner.")
            continue
        outp = Path("out") / "harvester.json"
        code, stdout, stderr = run_tool([exe_path, "-d", DOMAIN, "-b", "crtsh", "-l", "50", "-f", str(outp.with_suffix(""))], timeout=180)
        findings = []
        if outp.exists():
            findings.append({"sev": "info", "title": "theHarvester wrote a result file", "tool": "theHarvester"})
        add_ok(tool, f"theHarvester exit {code} (crtsh, cap 50)", findings)
        continue
    if exe == "ipsum-enrich":
        ipsum = Path("vendor/ipsum/ipsum.txt")
        if not ipsum.exists():
            add_skip(tool, "ipsum feed is not checked out on this runner.")
            continue
        import socket
        ips = set()
        try:
            for fam, _, _, _, addr in socket.getaddrinfo(DOMAIN, None):
                ips.add(addr[0])
        except Exception as e:
            add_ok(tool, f"resolve failed: {e}", [])
            continue
        bad = {}
        for line in ipsum.read_text(errors="replace").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if parts and parts[0] in ips:
                bad[parts[0]] = line[:80]
        findings = []
        for ip, ev in bad.items():
            findings.append({"sev": "medium", "title": f"Resolved address is listed on ipsum", "evidence": ev, "tool": "ipsum"})
        add_ok(tool, f"checked {len(ips)} address(es); listed={len(bad)}", findings)
        continue
    if exe == "grpc-reflect":
        exe_path = shutil.which("grpcurl")
        if not exe_path:
            add_skip(tool, "grpcurl is not installed, or no gRPC endpoint was fingerprinted.")
            continue
        if "grpc" not in text_fp and "application/grpc" not in text_fp:
            add_skip(tool, "Skipped automatically: no gRPC fingerprint.")
            continue
        code, stdout, stderr = run_tool([exe_path, "-max-time", "8", DOMAIN + ":443", "list"], timeout=30)
        findings = []
        if code == 0 and stdout.strip():
            findings.append({"sev": "info", "title": "gRPC reflection listed services", "evidence": stdout[:300], "tool": "grpcurl"})
        add_ok(tool, f"grpcurl exit {code}", findings)
        continue
    if exe == "ws-handshake":
        exe_path = shutil.which("websocat")
        if not exe_path:
            add_skip(tool, "websocat is not installed on this runner.")
            continue
        if "websocket" not in text_fp and "upgrade" not in text_fp:
            add_skip(tool, "Skipped automatically: no WebSocket upgrade fingerprinted; homepage still tried if a default /ws exists.")
            # still try one default path below
        code, stdout, stderr = run_tool([exe_path, "-u", "--one-message", "-T", "5", "wss://" + DOMAIN + "/"], timeout=20)
        add_ok(tool, f"websocat exit {code} (one handshake, no messages injected)", [])
        continue
    if exe == "smb-null-info":
        exe_path = shutil.which("enum4linux-ng") or shutil.which("enum4linux-ng.py")
        # Only if banner check found 445 — we opportunistically try connect first
        import socket as _s
        open445 = False
        try:
            sock = _s.create_connection((DOMAIN, 445), timeout=3)
            sock.close()
            open445 = True
        except Exception:
            open445 = False
        if not open445:
            add_skip(tool, "Skipped automatically: TCP 445 did not accept a connection.")
            continue
        if not exe_path:
            add_skip(tool, "enum4linux-ng is not installed; TCP 445 was open. Banner capture is in aggressive-banners.")
            continue
        code, stdout, stderr = run_tool([str(exe_path), "-S", DOMAIN], timeout=60)
        # Shares only; no user enum, no RID cycling, no auth.
        findings = []
        if "password" in (stdout + stderr).lower() and "guess" in (stdout + stderr).lower():
            add_ok(tool, "enum4linux-ng exited; password-guess text ignored.", [])
        else:
            if stdout.strip():
                findings.append({"sev": "info", "title": "SMB null-session information collected", "evidence": stdout[:300], "tool": "enum4linux-ng"})
            add_ok(tool, f"enum4linux-ng exit {code}", findings)
        continue
    if exe in {"owner-breach", "hibp-domain"}:
        script = ROOT / "scripts" / "owner_breach_monitor.py"
        if not script.exists():
            add_skip(tool, "Owner-scoped breach monitor script is missing.")
            continue
        # Gated to the same allowlist as the weekly workflow.
        allowed = {"hackers.college"}
        if DOMAIN not in allowed:
            add_skip(tool, "Skipped automatically: owner-scoped breach monitor is allowlisted for hackers.college only.")
            continue
        outp = Path("out") / "owner-breach-summary.json"
        code, stdout, stderr = run_tool(
            ["python3", str(script), "--domain", DOMAIN, "--allowlist", "hackers.college", "--out", str(outp)],
            timeout=90,
        )
        findings = []
        summary = {}
        if outp.exists():
            try:
                summary = json.loads(outp.read_text())
            except Exception:
                summary = {}
        # Never promote identifiers. The monitor writes aggregates only.
        if summary.get("status") == "ok":
            n = summary.get("account_count") or 0
            breaches = summary.get("breach_counts") or {}
            catalogue = summary.get("catalogue_breaches") or []
            mentions = summary.get("leak_site_mentions") or []
            if catalogue or n or mentions:
                findings.append({
                    "sev": "medium" if (n or catalogue or mentions) else "info",
                    "title": (
                        f"Owner-scoped monitor: {len(catalogue)} catalogue breach(es), "
                        f"{len(mentions)} leak-site mention(s), "
                        f"{n} owner address(es) in named breaches"
                    ),
                    "evidence": ", ".join(list(breaches)[:8]),
                    "tool": "aggressive-owner-breach",
                })
            add_ok(
                tool,
                f"Owner-scoped breach monitor aggregate: catalogue={len(catalogue)} leak_site={len(mentions)} accounts={n} breaches={len(breaches)}",
                findings,
            )
        elif summary.get("status") == "skipped":
            add_skip(tool, summary.get("reason") or (stdout or stderr or "Owner-scoped breach monitor skipped").strip()[:300])
        else:
            add_skip(tool, summary.get("reason") or (stdout or stderr or "Owner-scoped breach monitor failed").strip()[:300])
        continue

    if exe == "csp-eval":
        from detectors import run_detector
        findings, output = run_detector("aggressive-csp-clickjacking", DOMAIN, FINGERPRINT)
        add_ok(tool, "CSP evaluated by the first-party parser (csp-evaluator library is optional). " + output, findings)
        continue

    # default: record as safely acknowledged / context-skip rather than inventing a run
    add_skip(tool, tool.get("safe_defaults") or "Safe default recorded; full runner for this tool ships with the Build backend if a non-destructive mode applies.")

path = pathlib.Path("out")
path.mkdir(exist_ok=True)
(path / f"{CATEGORY}.json").write_text(json.dumps(out, indent=2))
print("wrote", path / f"{CATEGORY}.json", "tools", len(out["tools"]), "findings", len(out["findings"]), "skipped", len(out["skipped"]))

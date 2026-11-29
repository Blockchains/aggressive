#!/usr/bin/env python3
"""Safe, non-destructive first-party probes for a verified-owner hostname.

No injection, smuggling, fuzz, brute-force, or exploit payloads.
Timeouts are short. Evidence is truncated. Private/localhost targets are refused.
"""
from __future__ import annotations

import json
import re
import socket
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 8
UA = "Aggressive.ai-verified-scan/1.0 (+https://aggressive.ai; verified-owner)"
EXAMPLE_REDIRECT = "https://example.com/"

EXPOSURE_PATHS = [
    "/.git/HEAD", "/.git/config", "/.env", "/.env.production", "/.svn/entries",
    "/.DS_Store", "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql",
    "/wp-config.php.bak", "/wp-config.php~", "/config.php.bak", "/web.config.bak",
    "/.htpasswd", "/server-status", "/server-info", "/actuator", "/actuator/health",
    "/actuator/env", "/phpinfo.php", "/test.php", "/id_rsa", "/.ssh/id_rsa",
    "/crossdomain.xml", "/clientaccesspolicy.xml", "/sitemap.xml", "/robots.txt",
    "/.well-known/security.txt", "/security.txt", "/debug/default/view",
    "/graphql", "/graphiql", "/api/graphql",
]


def _ok_host(domain: str) -> bool:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or ".." in d or any(c in d for c in "/ \\:@?'\""):
        return False
    if d in {"localhost", "localhost.localdomain"} or d.endswith(".localhost"):
        return False
    if d.endswith(".local") or d.endswith(".internal"):
        return False
    # No raw IPs, no private literal
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", d):
        return False
    if ":" in d and not d.startswith("["):
        # bare IPv6
        return False
    return True


def _https(domain: str, path: str = "/", method: str = "GET", headers=None, timeout=TIMEOUT):
    url = "https://" + domain + path
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, method=method, headers=h)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(8192)
            return resp.status, dict(resp.headers.items()), body, url
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(4096)
        except Exception:
            pass
        return e.code, dict(e.headers.items()) if e.headers else {}, body, url
    except Exception as e:
        return None, {}, str(e).encode(), url


def _doh(name: str, typ: str):
    url = "https://cloudflare-dns.com/dns-query?name=" + urllib.parse.quote(name) + "&type=" + typ
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return {}


def run_detector(detector_id: str, domain: str, fingerprint: dict):
    if not _ok_host(domain):
        return [], "Refused: host is not a public hostname."
    fn = DETECTORS.get(detector_id)
    if not fn:
        return [], "Unknown detector " + detector_id
    try:
        return fn(domain, fingerprint or {})
    except Exception as e:
        return [{"sev": "info", "title": detector_id + " stopped early", "evidence": str(e)[:200], "tool": detector_id}], "error"


def csp_clickjacking(domain, fp):
    findings = []
    status, headers, body, url = _https(domain, "/")
    # Merge fingerprint headers (lowercase)
    hdrs = {k.lower(): v for k, v in (fp.get("headers") or {}).items()}
    for k, v in headers.items():
        hdrs[k.lower()] = v
    csp = hdrs.get("content-security-policy") or hdrs.get("content-security-policy-report-only") or ""
    xfo = hdrs.get("x-frame-options") or ""
    referrer = hdrs.get("referrer-policy") or ""
    xxss = hdrs.get("x-xss-protection") or ""
    xcto = hdrs.get("x-content-type-options") or ""
    coop = hdrs.get("cross-origin-opener-policy") or ""
    corp = hdrs.get("cross-origin-resource-policy") or ""
    acao = hdrs.get("access-control-allow-origin") or ""
    acac = hdrs.get("access-control-allow-credentials") or ""

    if not xfo and "frame-ancestors" not in csp.lower():
        findings.append({"sev": "medium", "title": "Clickjacking: no X-Frame-Options and no CSP frame-ancestors", "evidence": "Neither header is present on the homepage.", "tool": "aggressive-csp-clickjacking"})
    elif xfo.lower().strip() in {"allowall", "allow-from"}:
        findings.append({"sev": "medium", "title": "X-Frame-Options is a weak or obsolete value", "evidence": xfo[:200], "tool": "aggressive-csp-clickjacking"})
    if not csp:
        findings.append({"sev": "low", "title": "No Content-Security-Policy header", "evidence": "Homepage response has no CSP.", "tool": "aggressive-csp-clickjacking"})
    else:
        low = csp.lower()
        if "unsafe-inline" in low:
            findings.append({"sev": "low", "title": "CSP allows unsafe-inline", "evidence": csp[:300], "tool": "aggressive-csp-clickjacking"})
        if "unsafe-eval" in low:
            findings.append({"sev": "low", "title": "CSP allows unsafe-eval", "evidence": csp[:300], "tool": "aggressive-csp-clickjacking"})
        if "*" in low and "default-src" in low:
            findings.append({"sev": "low", "title": "CSP default-src looks overly broad", "evidence": csp[:300], "tool": "aggressive-csp-clickjacking"})
    if acao.strip() == "*" and acac.lower().strip() == "true":
        findings.append({"sev": "high", "title": "CORS allows any origin with credentials", "evidence": f"ACA-Origin={acao} ACA-Credentials={acac}", "tool": "aggressive-csp-clickjacking"})
    elif acao.strip() == "*":
        findings.append({"sev": "info", "title": "CORS Access-Control-Allow-Origin is *", "evidence": acao, "tool": "aggressive-csp-clickjacking"})
    if not referrer:
        findings.append({"sev": "info", "title": "No Referrer-Policy header", "evidence": "", "tool": "aggressive-csp-clickjacking"})
    if xcto.lower() != "nosniff":
        findings.append({"sev": "low", "title": "X-Content-Type-Options is not nosniff", "evidence": xcto or "missing", "tool": "aggressive-csp-clickjacking"})
    out = f"GET {url} status={status} csp={'yes' if csp else 'no'} xfo={xfo or 'missing'}"
    return findings, out


def host_header(domain, fp):
    # One request: send a non-owned Host and see if it is reflected in Location or body start.
    status, headers, body, url = _https(domain, "/", headers={"Host": "not-the-owner.invalid"})
    findings = []
    loc = ""
    for k, v in headers.items():
        if k.lower() == "location":
            loc = v
    text = (body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body))[:2000]
    blob = (loc + "\n" + text).lower()
    if "not-the-owner.invalid" in blob:
        findings.append({"sev": "medium", "title": "Host header value is reflected in the response", "evidence": (loc or text)[:300], "tool": "aggressive-host-header"})
    return findings, f"GET {url} with Host: not-the-owner.invalid status={status} reflected={bool(findings)}"


def open_redirect(domain, fp):
    params = ["next", "url", "redirect", "redir", "return", "returnurl", "return_to", "continue", "dest", "destination", "goto", "r"]
    findings = []
    checked = 0
    for p in params:
        qs = "?" + urllib.parse.urlencode({p: EXAMPLE_REDIRECT})
        status, headers, body, url = _https(domain, "/" + qs, method="GET")
        checked += 1
        loc = ""
        for k, v in headers.items():
            if k.lower() == "location":
                loc = v
        if loc.lower().startswith("https://example.com"):
            findings.append({"sev": "medium", "title": f"Open redirect via '{p}'", "evidence": f"Location: {loc[:300]}", "tool": "aggressive-open-redirect"})
    return findings, f"Checked {checked} common parameter names on / against {EXAMPLE_REDIRECT}."


def exposure(domain, fp):
    findings = []
    interesting = []
    for path in EXPOSURE_PATHS:
        status, headers, body, url = _https(domain, path, method="GET")
        if status is None:
            continue
        if status >= 400:
            continue
        ctype = ""
        for k, v in headers.items():
            if k.lower() == "content-type":
                ctype = v
        snippet = (body[:200] if isinstance(body, bytes) else b"")
        if path in {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/security.txt"}:
            interesting.append(f"{path} {status}")
            if path.endswith("robots.txt") and snippet and b"disallow:" in snippet.lower():
                findings.append({"sev": "info", "title": "robots.txt is present", "evidence": snippet.decode("utf-8", "replace")[:300], "tool": "aggressive-exposure"})
            continue
        # Treat 200 on sensitive paths as a finding
        findings.append({"sev": "high" if any(s in path for s in (".git", ".env", "id_rsa", "backup", ".sql", "wp-config", "htpasswd")) else "medium",
                         "title": f"Sensitive path responded {status}: {path}",
                         "evidence": f"content-type={ctype[:80]} body[0:80]={snippet[:80]!r}",
                         "tool": "aggressive-exposure"})
    return findings, f"Probed {len(EXPOSURE_PATHS)} well-known paths; {len(findings)} interesting responses. extras={interesting}"


def axfr(domain, fp):
    findings = []
    data = _doh(domain, "NS")
    nameservers = []
    for ans in data.get("Answer") or []:
        if ans.get("type") == 2 or str(ans.get("type")).upper() == "NS":
            nameservers.append(str(ans.get("data") or "").rstrip("."))
    notes = []
    for ns in nameservers[:6]:
        try:
            # RFC 1035 AXFR over TCP, short timeout. We only check whether the
            # server answers with more than a refusal — we do not walk a full zone.
            sock = socket.create_connection((ns, 53), timeout=5)
            sock.settimeout(5)
            qname = b"".join(p.encode() + bytes([len(p)]) if False else bytes([len(p)]) + p.encode("ascii", "ignore") for p in domain.split(".")) + b"\x00"
            # type AXFR=252, class IN=1
            header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
            question = qname + struct.pack("!HH", 252, 1)
            payload = header + question
            sock.sendall(struct.pack("!H", len(payload)) + payload)
            first = sock.recv(2)
            if len(first) == 2:
                ln = struct.unpack("!H", first)[0]
                body = b""
                while len(body) < min(ln, 4096):
                    chunk = sock.recv(min(4096 - len(body), ln - len(body)))
                    if not chunk:
                        break
                    body += chunk
                if len(body) >= 12:
                    rcode = body[3] & 0x0F
                    ancount = struct.unpack("!H", body[6:8])[0]
                    if rcode == 0 and ancount > 1:
                        findings.append({"sev": "high", "title": f"DNS zone transfer appears permitted on {ns}", "evidence": f"AXFR rcode=0 ancount={ancount} (truncated; records not copied into the log).", "tool": "aggressive-axfr"})
                    else:
                        notes.append(f"{ns}: rcode={rcode} ancount={ancount}")
            sock.close()
        except Exception as e:
            notes.append(f"{ns}: {type(e).__name__}")
    return findings, f"NS={nameservers[:6]} notes={notes}"


def banners(domain, fp):
    findings = []
    ports = [22, 25, 110, 143, 389, 445, 993, 995, 3389, 3306, 5432, 6379, 11211, 27017]
    notes = []
    # Resolve A only (public)
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
        ip = infos[0][4][0] if infos else None
    except Exception as e:
        return [], f"resolve failed: {e}"
    if not ip or ip.startswith(("10.", "127.", "0.")) or ip.startswith("192.168.") or ip.startswith("169.254."):
        if ip and (ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("127.") or ip.startswith("169.254.")):
            return [], "Resolved to a private address; banner check skipped."
        if ip and ip.startswith("172.") and 16 <= int(ip.split(".")[1]) <= 31:
            return [], "Resolved to a private address; banner check skipped."
    for port in ports:
        try:
            sock = socket.create_connection((ip, port), timeout=3)
            sock.settimeout(3)
            try:
                data = sock.recv(180)
            except socket.timeout:
                data = b""
            sock.close()
            banner = data.decode("latin-1", "replace").strip().replace("\r", " ").replace("\n", " ")[:160]
            notes.append(f"{port}:open {banner}")
            if banner:
                findings.append({"sev": "info", "title": f"Service banner on TCP {port}", "evidence": banner, "tool": "aggressive-banners"})
            else:
                findings.append({"sev": "info", "title": f"TCP {port} accepted a connection (no banner)", "evidence": ip, "tool": "aggressive-banners"})
        except Exception:
            continue
    # SNMP is UDP 161 — a single GetRequest would be a protocol probe; skip UDP to stay conservative.
    return findings, f"ip={ip} open={len(notes)} {notes}"


def ipv6(domain, fp):
    data = _doh(domain, "AAAA")
    addrs = []
    for ans in data.get("Answer") or []:
        t = ans.get("type")
        if t == 28 or str(t).upper() == "AAAA":
            addrs.append(str(ans.get("data") or ""))
    findings = []
    notes = []
    if not addrs:
        return [{"sev": "info", "title": "No AAAA record published", "evidence": "DoH type AAAA returned no addresses.", "tool": "aggressive-ipv6"}], "no AAAA"
    for ip in addrs[:4]:
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock.settimeout(5)
            ctx = ssl.create_default_context()
            sock.connect((ip, 443, 0, 0))
            ssock = ctx.wrap_socket(sock, server_hostname=domain)
            cert = ssock.getpeercert()
            tls = ssock.version()
            ssock.close()
            subj = ""
            if cert:
                subj = str(cert.get("subject") or "")[:200]
            findings.append({"sev": "info", "title": f"HTTPS on IPv6 {ip}", "evidence": f"tls={tls} subject={subj}", "tool": "aggressive-ipv6"})
            notes.append(f"{ip}:{tls}")
        except Exception as e:
            notes.append(f"{ip}:{type(e).__name__}:{e}")
            findings.append({"sev": "low", "title": f"IPv6 address published but HTTPS failed on {ip}", "evidence": str(e)[:200], "tool": "aggressive-ipv6"})
    return findings, f"AAAA={addrs} notes={notes}"


def oidc_oauth(domain, fp):
    paths = [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-protected-resource",
        "/.well-known/webfinger",
        "/.well-known/saml-configuration",
        "/saml/metadata",
        "/sso/saml/metadata",
        "/auth/saml/metadata",
        "/FederationMetadata/2007-06/FederationMetadata.xml",
    ]
    findings = []
    seen = []
    for path in paths:
        status, headers, body, url = _https(domain, path)
        if status is None or status >= 400:
            continue
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
        seen.append(f"{path} {status}")
        if "openid-configuration" in path or "oauth-authorization-server" in path:
            try:
                cfg = json.loads(text)
            except Exception:
                cfg = {}
            issuer = cfg.get("issuer") or ""
            auth = cfg.get("authorization_endpoint") or ""
            token = cfg.get("token_endpoint") or ""
            algs = cfg.get("id_token_signing_alg_values_supported") or []
            findings.append({"sev": "info", "title": f"OIDC/OAuth discovery document at {path}", "evidence": f"issuer={issuer} auth={auth} token={token}", "tool": "aggressive-oidc-oauth"})
            if "none" in [str(a).lower() for a in algs]:
                findings.append({"sev": "high", "title": "OIDC discovery advertises 'none' as a signing algorithm", "evidence": str(algs)[:300], "tool": "aggressive-oidc-oauth"})
            if cfg.get("token_endpoint_auth_methods_supported") and "none" in [str(x).lower() for x in cfg.get("token_endpoint_auth_methods_supported")]:
                findings.append({"sev": "low", "title": "Token endpoint allows a 'none' auth method", "evidence": str(cfg.get("token_endpoint_auth_methods_supported"))[:300], "tool": "aggressive-oidc-oauth"})
        elif "saml" in path.lower() or "FederationMetadata" in path:
            findings.append({"sev": "info", "title": f"SAML metadata endpoint responded {status}", "evidence": text[:300], "tool": "aggressive-oidc-oauth"})
        elif "webfinger" in path:
            findings.append({"sev": "info", "title": "WebFinger endpoint is present", "evidence": text[:200], "tool": "aggressive-oidc-oauth"})
    return findings, f"probed {len(paths)} discovery paths; present={seen}"


def smtp_banner(domain, fp):
    findings = []
    notes = []
    for port in (25, 587, 465):
        try:
            sock = socket.create_connection((domain, port), timeout=5)
            sock.settimeout(5)
            if port == 465:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=domain)
            banner = sock.recv(200).decode("latin-1", "replace").strip()[:180]
            findings.append({"sev": "info", "title": f"SMTP banner on TCP {port}", "evidence": banner, "tool": "aggressive-smtp"})
            if port != 465:
                sock.sendall(b"EHLO verified-owner-scan.invalid\r\n")
                ehlo = sock.recv(800).decode("latin-1", "replace")
                if "STARTTLS" not in ehlo.upper() and port == 587:
                    findings.append({"sev": "medium", "title": "Submission port 587 did not advertise STARTTLS", "evidence": ehlo[:300], "tool": "aggressive-smtp"})
                elif "STARTTLS" in ehlo.upper():
                    findings.append({"sev": "info", "title": f"STARTTLS advertised on TCP {port}", "evidence": "", "tool": "aggressive-smtp"})
                notes.append(f"{port}: {banner[:60]}")
            sock.close()
        except Exception as e:
            notes.append(f"{port}: {type(e).__name__}")
    return findings, str(notes)


def jwt_cookie(domain, fp):
    # Decode JWTs already present in fingerprint Set-Cookie / WWW-Authenticate / body snippets.
    # No cracking, no alg=none exploit, no signature bypass attempt.
    blob = json.dumps(fp)
    status, headers, body, url = _https(domain, "/")
    for k, v in headers.items():
        blob += "\n" + k + ": " + v
    blob += "\n" + (body.decode("utf-8", "replace") if isinstance(body, bytes) else "")
    pats = re.findall(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", blob)
    findings = []
    import base64

    def b64(seg):
        pad = "=" * (-len(seg) % 4)
        return base64.urlsafe_b64decode(seg + pad)

    seen = set()
    for tok in pats[:8]:
        if tok in seen:
            continue
        seen.add(tok)
        parts = tok.split(".")
        try:
            header = json.loads(b64(parts[0]).decode("utf-8", "replace"))
        except Exception:
            continue
        try:
            payload = json.loads(b64(parts[1]).decode("utf-8", "replace"))
        except Exception:
            payload = {}
        alg = str(header.get("alg") or "")
        typ = str(header.get("typ") or "")
        ev = f"alg={alg} typ={typ} keys={list(payload.keys())[:8]}"
        if alg.lower() == "none":
            findings.append({"sev": "high", "title": "JWT uses alg=none", "evidence": ev, "tool": "aggressive-jwt-decode"})
        elif alg.lower() in {"hs256", "hs384", "hs512"}:
            findings.append({"sev": "info", "title": f"JWT uses symmetric alg {alg} (not cracked)", "evidence": ev, "tool": "aggressive-jwt-decode"})
        else:
            findings.append({"sev": "info", "title": f"JWT observed (decode only) alg={alg}", "evidence": ev, "tool": "aggressive-jwt-decode"})
    return findings, f"tokens_seen={len(seen)}"


DETECTORS = {
    "aggressive-csp-clickjacking": csp_clickjacking,
    "aggressive-host-header": host_header,
    "aggressive-open-redirect": open_redirect,
    "aggressive-exposure": exposure,
    "aggressive-axfr": axfr,
    "aggressive-banners": banners,
    "aggressive-ipv6": ipv6,
    "aggressive-oidc-oauth": oidc_oauth,
    "aggressive-smtp": smtp_banner,
    "aggressive-jwt-decode": jwt_cookie,
}

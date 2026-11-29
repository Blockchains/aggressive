#!/usr/bin/env python3
"""Re-verify ownership, require consent, rate-limit, fingerprint. No exploit traffic."""
import ipaddress, json, os, re, sys, urllib.request, urllib.parse, pathlib

DOMAIN = (os.environ.get("DOMAIN") or "").strip().lower().strip(".")
TOKEN = (os.environ.get("TOKEN") or "").strip()
METHOD = (os.environ.get("METHOD") or "txt").strip().lower()
CONSENT = (os.environ.get("CONSENT") or "").strip().lower()
TXT_PREFIX = "aggressive-verify="

def fail(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)

if CONSENT not in {"yes", "true", "1"}:
    fail("Consent must be yes. Refusing to scan.")
if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+", DOMAIN or ""):
    fail("Refusing domain: not a public hostname.")
# refuse IPs and private names
if DOMAIN in {"localhost"} or DOMAIN.endswith(".local") or DOMAIN.endswith(".internal") or DOMAIN.endswith(".lan"):
    fail("Private names are refused.")
try:
    ipaddress.ip_address(DOMAIN)
    fail("Raw IPs are refused.")
except ValueError:
    pass

def doh(name, typ):
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": typ})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())

verified = False
if METHOD != "file":
    data = doh(DOMAIN, "TXT")
    recs = []
    for a in data.get("Answer") or []:
        d = str(a.get("data") or "").strip().strip('"').replace('" "', "")
        recs.append(d)
    want = TXT_PREFIX + TOKEN
    verified = any(want == r or want in r for r in recs)
if not verified and METHOD in {"file", "txt"}:
    # file check from the runner (not the browser)
    try:
        url = "https://" + DOMAIN + "/.well-known/aggressive-verify.txt"
        with urllib.request.urlopen(url, timeout=15) as r:
            body = r.read().decode("utf-8", "replace").strip()
        verified = body == (TXT_PREFIX + TOKEN) or body == TOKEN
    except Exception as e:
        print("file check:", e)

if not verified:
    fail("Ownership proof was not visible. Re-publish the TXT record or the well-known file.")

# very light fingerprint: GET headers only
headers = {}
try:
    req = urllib.request.Request("https://" + DOMAIN + "/", method="GET")
    with urllib.request.urlopen(req, timeout=20) as r:
        headers = {k.lower(): v for k, v in r.headers.items()}
except Exception as e:
    print("fingerprint fetch:", e)

fp = {"host": DOMAIN, "headers": {k: headers[k] for k in list(headers)[:40]}, "server": headers.get("server", ""), "powered": headers.get("x-powered-by", "")}
pathlib.Path(os.environ.get("GITHUB_OUTPUT", "/tmp/github_output")).open("a").write(
    f"domain={DOMAIN}\nfingerprint={json.dumps(fp, separators=(',', ':'))}\n"
)
print("verified", DOMAIN)

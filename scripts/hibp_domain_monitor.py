#!/usr/bin/env python3
"""Owner-scoped Have I Been Pwned domain monitoring.

Queries the official HIBP *domain search* API for one domain the operator
owns and has verified with Have I Been Pwned. Default domain: hackers.college.

This is not credential harvesting. It does not scrape paste sites, stealer
logs, or breach corpora. It does not call third-party leak-search services.
HIBP's domain search returns, for a domain the owner has verified with HIBP,
which of that domain's accounts appeared in which named breaches.

Public output is aggregate only: breach names and account counts.
Email local-parts, full addresses, passwords, password hashes, and raw API
payloads are never written to stdout, stderr, logs, or output files.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
import urllib.error
import urllib.request

API = "https://haveibeenpwned.com/api/v3/breacheddomain/{domain}"
UA = "Aggressive.ai-hibp-domain/1.0 (+https://aggressive.ai; owner-scoped domain monitor)"
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
DEFAULT_DOMAIN = "hackers.college"


def _ok_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or not DOMAIN_RE.fullmatch(d):
        raise SystemExit("Refusing domain: use a registrable hostname such as hackers.college")
    if d in {"localhost", "example.com", "example.net", "example.org"}:
        raise SystemExit("Refusing example or localhost domain")
    return d


def _redact(text: str, key: str) -> str:
    if not text:
        return ""
    if key:
        text = text.replace(key, "[redacted]")
    # never leak email-shaped strings into errors we print
    text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[redacted-email]", text)
    return text[:400]


def _aggregate(payload: dict) -> dict:
    """Collapse HIBP's alias->breaches map into counts. Drop identifiers."""
    breach_counts = {}
    account_count = 0
    if not isinstance(payload, dict):
        return {"account_count": 0, "breach_counts": {}}
    for _alias, breaches in payload.items():
        account_count += 1
        names = breaches if isinstance(breaches, list) else [breaches]
        for name in names:
            if not name:
                continue
            key = str(name)[:80]
            breach_counts[key] = breach_counts.get(key, 0) + 1
    return {"account_count": account_count, "breach_counts": dict(sorted(breach_counts.items()))}


def _diff(previous: dict | None, current: dict) -> dict:
    prev_counts = (previous or {}).get("breach_counts") or {}
    curr_counts = current.get("breach_counts") or {}
    new_breaches = sorted(set(curr_counts) - set(prev_counts))
    gone_breaches = sorted(set(prev_counts) - set(curr_counts))
    increased = sorted(
        name for name, n in curr_counts.items() if n > (prev_counts.get(name) or 0)
    )
    prev_accounts = (previous or {}).get("account_count")
    return {
        "account_count_delta": None if prev_accounts is None else current["account_count"] - prev_accounts,
        "new_breaches": new_breaches,
        "removed_breaches": gone_breaches,
        "breaches_with_increased_count": increased,
    }


def fetch_domain(domain: str, api_key: str) -> tuple[int, dict | None, str]:
    req = urllib.request.Request(
        API.format(domain=domain),
        headers={
            "User-Agent": UA,
            "hibp-api-key": api_key,
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            try:
                payload = json.loads(raw.decode("utf-8", "replace"))
            except json.JSONDecodeError:
                return resp.status, None, "HIBP returned a non-JSON body"
            return resp.status, payload if isinstance(payload, dict) else None, "ok"
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")
        except Exception:
            pass
        return e.code, None, _redact(body or (e.reason or ""), api_key)
    except Exception as e:
        return 0, None, _redact(str(e), api_key)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Owner-scoped HIBP domain monitor (aggregate output only).")
    parser.add_argument("--domain", default=os.environ.get("HIBP_DOMAIN") or DEFAULT_DOMAIN)
    parser.add_argument("--out", default="out/hibp-summary.json")
    parser.add_argument("--previous", default=os.environ.get("HIBP_PREVIOUS") or "")
    parser.add_argument("--allowlist", default=os.environ.get("HIBP_ALLOWED_DOMAINS") or "")
    args = parser.parse_args(argv)

    domain = _ok_domain(args.domain)
    allow = [x.strip().lower().rstrip(".") for x in (args.allowlist or "").split(",") if x.strip()]
    if allow and domain not in allow:
        print(f"skip: {domain} is not in the owner allowlist for this monitor", file=sys.stderr)
        return 0

    api_key = (os.environ.get("HIBP_API_KEY") or "").strip()
    if not api_key:
        summary = {
            "domain": domain,
            "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": "skipped",
            "reason": "HIBP_API_KEY is not set. The domain must also be verified in the operator's Have I Been Pwned account.",
            "account_count": 0,
            "breach_counts": {},
            "source": "haveibeenpwned-domain-search",
        }
        _write(args.out, summary)
        print("skip: no HIBP_API_KEY configured (no request was sent)")
        return 0

    status, payload, detail = fetch_domain(domain, api_key)
    checked_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if status == 200 and payload is not None:
        agg = _aggregate(payload)
        state = "ok"
        reason = "Domain search completed. Identifiers omitted from this summary."
    elif status == 404:
        # HIBP uses 404 when the verified domain has no breached accounts,
        # or when the domain is not in the key's verified set. We do not
        # invent a distinction that would require logging identifiers.
        agg = {"account_count": 0, "breach_counts": {}}
        state = "ok"
        reason = "HIBP returned 404 (no breached accounts for this verified domain, or the domain is not verified on this API key)."
    elif status in {401, 403}:
        agg = {"account_count": 0, "breach_counts": {}}
        state = "skipped"
        reason = f"HIBP returned HTTP {status}. Check the API key and that {domain} is verified in the HIBP account. {detail}"
    else:
        agg = {"account_count": 0, "breach_counts": {}}
        state = "error"
        reason = f"HIBP request failed (HTTP {status or 'n/a'}). {detail}"

    previous = None
    if args.previous:
        try:
            previous = json.loads(open(args.previous, encoding="utf-8").read())
            if not isinstance(previous, dict):
                previous = None
        except Exception:
            previous = None

    summary = {
        "domain": domain,
        "checked_at": checked_at,
        "status": state,
        "reason": reason,
        "account_count": agg["account_count"],
        "breach_counts": agg["breach_counts"],
        "diff": _diff(previous, agg) if previous else None,
        "source": "haveibeenpwned-domain-search",
        "source_docs": "https://haveibeenpwned.com/API/v3#DomainEnumeration",
    }
    _write(args.out, summary)
    # Human-readable aggregate only
    print(f"domain={domain} status={state} accounts={agg['account_count']} breaches={len(agg['breach_counts'])}")
    if summary["diff"]:
        d = summary["diff"]
        print(
            "diff: account_delta="
            + str(d.get("account_count_delta"))
            + " new_breaches="
            + str(len(d.get("new_breaches") or []))
            + " increased="
            + str(len(d.get("breaches_with_increased_count") or []))
        )
    if state == "error":
        return 2
    return 0


def _write(path: str, data: dict) -> None:
    if not path:
        return
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=False)
        fh.write("\n")


if __name__ == "__main__":
    raise SystemExit(main())

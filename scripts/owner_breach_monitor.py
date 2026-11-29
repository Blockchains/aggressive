#!/usr/bin/env python3
"""Owner-scoped breach monitor that does not require an API key.

Default domain: hackers.college (must be on the operator allowlist).

Free sources used with no key:
  1. Have I Been Pwned public breach catalogue filtered by Domain=
     (breaches that list this domain as the breach *source*).
  2. XposedOrNot public breach catalogue filtered by domain=
     (same kind of source-domain catalogue, no key).
  3. RansomLook public search (ransomware leak-site posts that name
     the domain). No key. Magnet / dump links are discarded.
  4. Optional: XposedOrNot /v1/check-email for addresses the *owner*
     supplies, and only if they are on the allowlisted domain.
     Returns breach names only. No passwords.

Optional upgrade, used only when HIBP_API_KEY is set:
  Official HIBP domain search for a domain the owner has also verified
  with Have I Been Pwned.

This is not credential harvesting. It does not scrape paste sites,
stealer logs, DeHashed, h8mail, or breach corpora. Public output is
aggregate only: breach names, counts, and leak-site mention titles.
Email local-parts, full addresses, passwords, password hashes, magnet
links, and raw API payloads are never written to stdout, stderr, logs,
or output files.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = (
    "Aggressive.ai-owner-breach-monitor/1.0 "
    "(+https://aggressive.ai; owner-scoped breach monitor)"
)
DEFAULT_DOMAIN = "hackers.college"
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})$")
EMAIL_IN_TEXT = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

HIBP_CATALOGUE = "https://haveibeenpwned.com/api/v3/breaches"
HIBP_DOMAIN_SEARCH = "https://haveibeenpwned.com/api/v3/breacheddomain/{domain}"
XON_CATALOGUE = "https://api.xposedornot.com/v1/breaches"
XON_CHECK_EMAIL = "https://api.xposedornot.com/v1/check-email/{email}"
RANSOMLOOK_SEARCH = "https://www.ransomlook.io/api/search"

# Stay under XposedOrNot's free-tier 2 req/s cap.
XON_EMAIL_PAUSE_SEC = 0.6


def _ok_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or not DOMAIN_RE.fullmatch(d):
        raise SystemExit("Refusing domain: use a registrable hostname such as hackers.college")
    if d in {"localhost", "example.com", "example.net", "example.org"}:
        raise SystemExit("Refusing example or localhost domain")
    return d


def _redact(text: str, *secrets: str) -> str:
    if not text:
        return ""
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[redacted]")
    text = EMAIL_IN_TEXT.sub("[redacted-email]", text)
    text = re.sub(r"magnet:\?[^\s\"']+", "[redacted-magnet]", text, flags=re.I)
    return text[:400]


def _request(url: str, headers: dict | None = None, timeout: int = 30) -> tuple[int, object | None, str]:
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            try:
                payload = json.loads(raw.decode("utf-8", "replace"))
            except json.JSONDecodeError:
                return resp.status, None, "endpoint returned a non-JSON body"
            return resp.status, payload, "ok"
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")
        except Exception:
            pass
        parsed = None
        try:
            parsed = json.loads(body) if body else None
        except json.JSONDecodeError:
            parsed = None
        return e.code, parsed, _redact(body or (e.reason or ""))
    except Exception as e:
        return 0, None, _redact(str(e))


def _load_previous(path: str) -> dict | None:
    if not path:
        return None
    try:
        data = json.loads(open(path, encoding="utf-8").read())
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _diff(previous: dict | None, current_counts: dict, current_accounts: int | None) -> dict | None:
    if previous is None:
        return None
    prev_counts = (previous.get("breach_counts") or {}) if isinstance(previous, dict) else {}
    curr_counts = current_counts or {}
    prev_accounts = previous.get("account_count") if isinstance(previous, dict) else None
    return {
        "account_count_delta": None if prev_accounts is None or current_accounts is None else current_accounts - prev_accounts,
        "new_breaches": sorted(set(curr_counts) - set(prev_counts)),
        "removed_breaches": sorted(set(prev_counts) - set(curr_counts)),
        "breaches_with_increased_count": sorted(
            name for name, n in curr_counts.items() if n > (prev_counts.get(name) or 0)
        ),
    }


def _leak_diff(previous: dict | None, titles: list[str]) -> list[str]:
    if previous is None:
        return []
    prev = previous.get("leak_site_titles") or []
    if not isinstance(prev, list):
        prev = []
    return sorted(set(titles) - set(prev))


def _parse_emails(raw: str, domain: str) -> tuple[list[str], int]:
    """Return (accepted, rejected_count). Accepted values are never logged by the caller."""
    if not raw:
        return [], 0
    parts = re.split(r"[,\s;]+", raw.replace("mailto:", " "))
    accepted: list[str] = []
    rejected = 0
    seen = set()
    for part in parts:
        item = part.strip().strip("<>").lower()
        if not item:
            continue
        m = EMAIL_RE.fullmatch(item)
        if not m or m.group(1).rstrip(".") != domain:
            rejected += 1
            continue
        if item not in seen:
            seen.add(item)
            accepted.append(item)
    return accepted, rejected


def _read_emails_file(path: str) -> str:
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except FileNotFoundError:
        return ""
    except Exception:
        return ""


def fetch_hibp_catalogue(domain: str) -> dict:
    url = HIBP_CATALOGUE + "?" + urllib.parse.urlencode({"Domain": domain})
    status, payload, detail = _request(url)
    if status == 200 and isinstance(payload, list):
        breaches = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name") or "").strip()[:80]
            if not name:
                continue
            classes = item.get("DataClasses") or []
            if not isinstance(classes, list):
                classes = []
            breaches.append({
                "name": name,
                "breach_date": str(item.get("BreachDate") or "")[:16],
                "pwn_count": item.get("PwnCount") if isinstance(item.get("PwnCount"), int) else None,
                "data_classes": [str(c)[:60] for c in classes[:20]],
            })
        return {"status": "ok", "breaches": breaches, "detail": "ok"}
    return {"status": "error", "breaches": [], "detail": f"HTTP {status or 'n/a'}: {detail}"}


def fetch_xon_catalogue(domain: str) -> dict:
    url = XON_CATALOGUE + "?" + urllib.parse.urlencode({"domain": domain})
    status, payload, detail = _request(url)
    if status == 200 and isinstance(payload, dict):
        st = str(payload.get("status") or "").lower()
        exposed = payload.get("exposedBreaches")
        if exposed is None or st in {"not found", "not_found"}:
            return {"status": "ok", "breaches": [], "detail": "no catalogue entries for this domain"}
        if not isinstance(exposed, list):
            exposed = []
        breaches = []
        for item in exposed:
            if not isinstance(item, dict):
                continue
            name = str(item.get("breachID") or item.get("breachId") or item.get("name") or "").strip()[:80]
            if not name:
                continue
            classes = item.get("exposedData") or []
            if not isinstance(classes, list):
                classes = []
            records = item.get("exposedRecords")
            breaches.append({
                "name": name,
                "breach_date": str(item.get("breachedDate") or "")[:16],
                "pwn_count": records if isinstance(records, int) else None,
                "data_classes": [str(c)[:60] for c in classes[:20]],
            })
        return {"status": "ok", "breaches": breaches, "detail": "ok"}
    return {"status": "error", "breaches": [], "detail": f"HTTP {status or 'n/a'}: {detail}"}


def fetch_ransomlook(domain: str) -> dict:
    url = RANSOMLOOK_SEARCH + "?" + urllib.parse.urlencode({"q": domain})
    status, payload, detail = _request(url)
    if status == 200 and isinstance(payload, dict):
        mentions = []
        titles = []
        for bucket in ("posts", "leaks", "notes", "groups", "markets"):
            rows = payload.get(bucket) or []
            if not isinstance(rows, list):
                continue
            for item in rows:
                if not isinstance(item, dict):
                    continue
                title = _redact(str(item.get("post_title") or item.get("name") or item.get("title") or "").strip())[:160]
                group = _redact(str(item.get("group_name") or item.get("group") or "").strip())[:80]
                discovered = str(item.get("discovered") or item.get("date") or "")[:32]
                if not title and not group:
                    continue
                mentions.append({
                    "bucket": bucket,
                    "title": title,
                    "group": group,
                    "discovered": discovered,
                })
                if title:
                    titles.append(title)
        return {"status": "ok", "mentions": mentions, "titles": titles, "detail": "ok"}
    return {"status": "error", "mentions": [], "titles": [], "detail": f"HTTP {status or 'n/a'}: {detail}"}


def _xon_breach_names(payload: object) -> list[str]:
    names: list[str] = []
    if isinstance(payload, dict):
        st = str(payload.get("status") or "").lower()
        err = payload.get("Error") or payload.get("error") or payload.get("message")
        if st in {"not found", "not_found"} or (err and not payload.get("breaches")):
            return []
        breaches = payload.get("breaches")
        # Documented shape: {"breaches": [["Adobe", "LinkedIn"]], "status": "success"}
        if isinstance(breaches, list):
            flat = []
            for item in breaches:
                if isinstance(item, list):
                    flat.extend(item)
                elif item:
                    flat.append(item)
            for name in flat:
                s = str(name).strip()[:80]
                if s:
                    names.append(s)
    return names


def fetch_xon_emails(emails: list[str]) -> dict:
    """Check owner-supplied addresses. Never returns the addresses themselves."""
    breach_counts: dict[str, int] = {}
    in_breaches = 0
    checked = 0
    errors = 0
    last_detail = "ok"
    for i, email in enumerate(emails):
        if i:
            time.sleep(XON_EMAIL_PAUSE_SEC)
        url = XON_CHECK_EMAIL.format(email=urllib.parse.quote(email, safe=""))
        status, payload, detail = _request(url)
        if status == 200 and payload is not None:
            names = _xon_breach_names(payload)
            checked += 1
            if names:
                in_breaches += 1
                for name in names:
                    breach_counts[name] = breach_counts.get(name, 0) + 1
        elif status == 429:
            errors += 1
            last_detail = "XposedOrNot rate-limited the free email check (HTTP 429)"
            # One back-off, then continue the remaining addresses if possible.
            time.sleep(2)
        else:
            errors += 1
            last_detail = f"HTTP {status or 'n/a'}: {detail}"
    state = "ok" if checked or not emails else "error"
    if checked and errors and not breach_counts:
        # Partial success still counts as ok if any address was checked.
        state = "ok"
    return {
        "status": state,
        "addresses_checked": checked,
        "addresses_in_breaches": in_breaches,
        "addresses_errored": errors,
        "breach_counts": dict(sorted(breach_counts.items())),
        "detail": last_detail,
    }


def fetch_hibp_domain_search(domain: str, api_key: str) -> dict:
    url = HIBP_DOMAIN_SEARCH.format(domain=domain)
    status, payload, detail = _request(url, headers={"hibp-api-key": api_key})
    # Redact the key from any residual detail (headers are not logged; body might echo).
    detail = _redact(detail, api_key)
    if status == 200 and isinstance(payload, dict):
        breach_counts: dict[str, int] = {}
        account_count = 0
        for _alias, breaches in payload.items():
            account_count += 1
            names = breaches if isinstance(breaches, list) else [breaches]
            for name in names:
                if not name:
                    continue
                key = str(name)[:80]
                breach_counts[key] = breach_counts.get(key, 0) + 1
        return {
            "status": "ok",
            "account_count": account_count,
            "breach_counts": dict(sorted(breach_counts.items())),
            "detail": "Domain search completed. Identifiers omitted from this summary.",
        }
    if status == 404:
        return {
            "status": "ok",
            "account_count": 0,
            "breach_counts": {},
            "detail": "HIBP returned 404 (no breached accounts for this verified domain, or the domain is not verified on this API key).",
        }
    if status in {401, 403}:
        return {
            "status": "skipped",
            "account_count": 0,
            "breach_counts": {},
            "detail": f"HIBP returned HTTP {status}. Check the API key and that {domain} is verified in the HIBP account.",
        }
    return {
        "status": "error",
        "account_count": 0,
        "breach_counts": {},
        "detail": f"HIBP domain search failed (HTTP {status or 'n/a'}). {detail}",
    }


def _contains_identifiers(data: dict) -> bool:
    blob = json.dumps(data)
    if EMAIL_IN_TEXT.search(blob):
        return True
    if re.search(r"magnet:\?", blob, re.I):
        return True
    # Raw password material, not the word "password" in prose reasons.
    if re.search(r'"password"\s*:\s*"[^"]+"', blob, re.I):
        return True
    if "local-part" in blob.lower():
        return True
    return False


def _write(path: str, data: dict) -> None:
    if not path:
        return
    if _contains_identifiers(data):
        raise SystemExit("Refusing to write a summary that looks like it contains identifiers")
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=False)
        fh.write("\n")


def _merge_catalogue(*groups: list[dict]) -> list[dict]:
    by_name: dict[str, dict] = {}
    for group in groups:
        for item in group:
            name = item.get("name")
            if not name:
                continue
            existing = by_name.get(name)
            if existing is None:
                by_name[name] = dict(item)
                continue
            # Prefer a known pwn_count / date when one source omitted it.
            if existing.get("pwn_count") is None and item.get("pwn_count") is not None:
                existing["pwn_count"] = item["pwn_count"]
            if not existing.get("breach_date") and item.get("breach_date"):
                existing["breach_date"] = item["breach_date"]
            classes = list(dict.fromkeys((existing.get("data_classes") or []) + (item.get("data_classes") or [])))
            existing["data_classes"] = classes[:20]
    return [by_name[k] for k in sorted(by_name)]


def build_summary(
    domain: str,
    *,
    emails: list[str],
    emails_rejected: int,
    emails_configured: bool,
    hibp_key: str,
    previous: dict | None,
    hibp_cat: dict,
    xon_cat: dict,
    ransom: dict,
    xon_emails: dict | None,
    hibp_search: dict | None,
) -> dict:
    catalogue = _merge_catalogue(hibp_cat.get("breaches") or [], xon_cat.get("breaches") or [])
    leak_mentions = ransom.get("mentions") or []
    leak_titles = ransom.get("titles") or []

    breach_counts: dict[str, int] = {}
    for item in catalogue:
        # Catalogue entries are source-domain breaches (one event), count as present.
        breach_counts[item["name"]] = max(breach_counts.get(item["name"], 0), 1)
    if xon_emails and xon_emails.get("breach_counts"):
        for name, n in xon_emails["breach_counts"].items():
            breach_counts[name] = max(breach_counts.get(name, 0), n)
    if hibp_search and hibp_search.get("breach_counts"):
        for name, n in hibp_search["breach_counts"].items():
            breach_counts[name] = max(breach_counts.get(name, 0), n)
    breach_counts = dict(sorted(breach_counts.items()))

    account_count = None
    if hibp_search and hibp_search.get("status") == "ok":
        account_count = hibp_search.get("account_count") or 0
    elif xon_emails and emails_configured:
        account_count = xon_emails.get("addresses_in_breaches") or 0

    free_ok = [
        hibp_cat.get("status") == "ok",
        xon_cat.get("status") == "ok",
        ransom.get("status") == "ok",
    ]
    if xon_emails is not None:
        free_ok.append(xon_emails.get("status") == "ok")

    if any(free_ok):
        state = "ok"
        reason = (
            "Free no-key sources completed. Output is aggregate only. "
            "Catalogue entries are breaches that list this domain as the published source. "
            "Owner-supplied addresses, if configured, are checked with XposedOrNot and are not recorded."
        )
    else:
        state = "error"
        reason = "All free no-key sources failed. No identifiers were written."

    sources_used = []
    sources_used.append({"id": "hibp-catalogue", "status": hibp_cat.get("status"), "detail": hibp_cat.get("detail")})
    sources_used.append({"id": "xposedornot-catalogue", "status": xon_cat.get("status"), "detail": xon_cat.get("detail")})
    sources_used.append({"id": "ransomlook", "status": ransom.get("status"), "detail": ransom.get("detail")})
    if emails_configured:
        sources_used.append({
            "id": "xposedornot-check-email",
            "status": (xon_emails or {}).get("status") or "skipped",
            "detail": (xon_emails or {}).get("detail") or "not run",
        })
    else:
        sources_used.append({
            "id": "xposedornot-check-email",
            "status": "skipped",
            "detail": "No owner email allowlist supplied. Catalogue and leak-site checks still ran.",
        })
    if hibp_search is not None:
        sources_used.append({
            "id": "hibp-domain-search",
            "status": hibp_search.get("status"),
            "detail": "optional HIBP domain search (API key present). " + str(hibp_search.get("detail") or ""),
        })
    else:
        sources_used.append({
            "id": "hibp-domain-search",
            "status": "skipped",
            "detail": "Optional. Set HIBP_API_KEY and verify the domain in Have I Been Pwned to enable.",
        })

    email_block = {
        "configured": emails_configured,
        "addresses_supplied": len(emails) if emails_configured else 0,
        "addresses_rejected_not_on_domain": emails_rejected,
        "addresses_checked": (xon_emails or {}).get("addresses_checked") if xon_emails else 0,
        "addresses_in_breaches": (xon_emails or {}).get("addresses_in_breaches") if xon_emails else 0,
        "breach_counts": (xon_emails or {}).get("breach_counts") or {},
        "status": (xon_emails or {}).get("status") if xon_emails else "skipped",
    }

    diff = _diff(previous, breach_counts, account_count)
    if diff is not None:
        diff["new_leak_site_mentions"] = _leak_diff(previous, leak_titles)

    return {
        "domain": domain,
        "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": state,
        "reason": reason,
        "sources_used": sources_used,
        "catalogue_breaches": catalogue,
        "leak_site_mentions": leak_mentions,
        "leak_site_titles": leak_titles,
        "owner_email_checks": email_block,
        "hibp_domain_search": (
            {
                "enabled": True,
                "status": hibp_search.get("status"),
                "account_count": hibp_search.get("account_count") or 0,
                "breach_counts": hibp_search.get("breach_counts") or {},
                "detail": hibp_search.get("detail"),
            }
            if hibp_search is not None
            else {"enabled": False, "status": "skipped"}
        ),
        "account_count": account_count or 0,
        "breach_counts": breach_counts,
        "diff": diff,
        "source": "owner-scoped-no-key-monitor",
        "source_docs": [
            "https://haveibeenpwned.com/API/v3#AllBreaches",
            "https://xposedornot.com/api_doc",
            "https://www.ransomlook.io/doc/",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Owner-scoped breach monitor (no API key required; aggregate output only)."
    )
    parser.add_argument("--domain", default=os.environ.get("BREACH_DOMAIN") or os.environ.get("HIBP_DOMAIN") or DEFAULT_DOMAIN)
    parser.add_argument("--out", default="out/owner-breach-summary.json")
    parser.add_argument("--previous", default=os.environ.get("BREACH_PREVIOUS") or os.environ.get("HIBP_PREVIOUS") or "")
    parser.add_argument("--allowlist", default=os.environ.get("BREACH_ALLOWED_DOMAINS") or os.environ.get("HIBP_ALLOWED_DOMAINS") or "")
    parser.add_argument(
        "--emails-file",
        default=os.environ.get("OWNER_EMAIL_ALLOWLIST_FILE") or "",
        help="Optional file of owner-supplied addresses on the allowlisted domain (never committed).",
    )
    args = parser.parse_args(argv)

    domain = _ok_domain(args.domain)
    allow = [x.strip().lower().rstrip(".") for x in (args.allowlist or "").split(",") if x.strip()]
    if allow and domain not in allow:
        print(f"skip: {domain} is not in the owner allowlist for this monitor", file=sys.stderr)
        summary = {
            "domain": domain,
            "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": "skipped",
            "reason": "Domain is not in the owner allowlist for this monitor.",
            "account_count": 0,
            "breach_counts": {},
            "source": "owner-scoped-no-key-monitor",
        }
        _write(args.out, summary)
        return 0

    raw_emails = _read_emails_file(args.emails_file)
    if not raw_emails:
        raw_emails = os.environ.get("OWNER_EMAIL_ALLOWLIST") or ""
    emails, rejected = _parse_emails(raw_emails, domain)
    emails_configured = bool(raw_emails.strip())

    hibp_cat = fetch_hibp_catalogue(domain)
    xon_cat = fetch_xon_catalogue(domain)
    ransom = fetch_ransomlook(domain)

    xon_emails = None
    if emails:
        xon_emails = fetch_xon_emails(emails)
    elif emails_configured and rejected and not emails:
        xon_emails = {
            "status": "skipped",
            "addresses_checked": 0,
            "addresses_in_breaches": 0,
            "addresses_errored": 0,
            "breach_counts": {},
            "detail": "Every supplied address was rejected because it is not on the allowlisted domain.",
        }

    hibp_key = (os.environ.get("HIBP_API_KEY") or "").strip()
    hibp_search = fetch_hibp_domain_search(domain, hibp_key) if hibp_key else None

    previous = _load_previous(args.previous)
    summary = build_summary(
        domain,
        emails=emails,
        emails_rejected=rejected,
        emails_configured=emails_configured,
        hibp_key=hibp_key,
        previous=previous,
        hibp_cat=hibp_cat,
        xon_cat=xon_cat,
        ransom=ransom,
        xon_emails=xon_emails,
        hibp_search=hibp_search,
    )
    # Drop the key from memory use in reason strings (never included).
    _write(args.out, summary)

    print(
        f"domain={domain} status={summary['status']} "
        f"catalogue={len(summary['catalogue_breaches'])} "
        f"leak_site_mentions={len(summary['leak_site_mentions'])} "
        f"owner_addresses_checked={summary['owner_email_checks']['addresses_checked']} "
        f"named_breaches={len(summary['breach_counts'])}"
    )
    if summary.get("diff"):
        d = summary["diff"]
        print(
            "diff: account_delta="
            + str(d.get("account_count_delta"))
            + " new_breaches="
            + str(len(d.get("new_breaches") or []))
            + " increased="
            + str(len(d.get("breaches_with_increased_count") or []))
            + " new_leak_site_mentions="
            + str(len(d.get("new_leak_site_mentions") or []))
        )
    if summary["status"] == "error":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

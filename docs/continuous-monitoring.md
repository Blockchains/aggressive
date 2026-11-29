# Continuous monitoring, full-port discovery, and org-wide mapping

This note describes how Aggressive.ai closes three capability gaps with
open-source tools, plus owner-scoped breach monitoring for a domain the
operator owns. Nothing here is internet-wide scanning, credential
harvesting, or autonomous exploitation.

Catalogue and forks: [`data/tools.json`](../data/tools.json). Screening
record: [`docs/gap-abc-screening.md`](gap-abc-screening.md).

## Gap A — Continuous monitoring (scheduling, diffing, alerting)

Commercial EASM platforms run continuously and alert on change.
Aggressive.ai's automatic scan is still on-demand. Open source gets close
on *owned* hosts by repeating the verified-owner scan on a schedule,
diffing results, and sending the delta to a notifier.

### GitHub Actions pattern (verified-owned hosts only)

1. Reuse [`.github/workflows/verified-full-scan.yml`](../.github/workflows/verified-full-scan.yml).
   It already re-checks ownership, requires consent, rate-limits, and
   skips tools with no non-destructive mode. Do not point it at hosts you
   do not own. Do not add a cron until those checks stay in place.
2. Schedule it (for example a weekly `cron`) only after ownership
   verification and consent are supplied through the existing inputs or
   a repository-dispatch payload the owner controls.
3. Store each merged report as an Actions artifact under a stable name
   (or in private storage once the site is on Build). On a public
   repository, artifacts are public — treat reports as public unless
   they are moved to private storage.
4. On the next run, download the previous artifact, diff finding
   identifiers and titles, and keep only new, removed, or worsened
   items.
5. Send that delta with [projectdiscovery/notify](https://github.com/Blockchains/notify)
   (Slack, Discord, Telegram, email, and similar). notify is an alert
   transport, not a scanner, and is not auto-executed as a check.

That is continuous monitoring in the open-source sense: repeated safe
scans of a proven-owned host, a result diff, and an alert. It is not
managed 24/7 monitoring, a SOC, or a substitute for Bitsight-style
continuous ratings.

### Self-hosted orchestration platforms (not auto-executed)

These are forked and catalogued for a permissioned, self-hosted
deployment. They are too heavy, and in some cases too broad, for the
automatic Actions scan, so they stay dark there:

- [reNgine](https://github.com/Blockchains/rengine) — recon framework
  with engines, a database, a UI, and continuous monitoring of
  configured targets.
- [Osmedeus](https://github.com/Blockchains/osmedeus) — workflow
  orchestration for recon on scoped targets.
- [reconFTW](https://github.com/Blockchains/reconftw) — an opinionated
  recon workflow. Some modules are more than passive OSINT; those stay
  non-automatic.
- [DefectDojo](https://github.com/Blockchains/django-DefectDojo) —
  vulnerability management: import, deduplicate, trend, and ticket
  findings across repeated scans (the diff/history layer). Faraday is
  already in the catalogue for a similar role.

## Gap B — Full-port discovery (not internet-wide)

Censys and Cortex Xpanse observe the whole internet, including all
65,535 ports, continuously. An open-source stack must not do that.

- The automatic scan still uses a short port list on the verified host
  only (80, 443, 8080, 8443, rate-limited).
- A full 1–65535 scan is available only in the permissioned stack, only
  against hosts the operator has proven they own, and is never
  auto-executed. Internet-wide sweeps stay out of scope, including with
  masscan and zmap.
- Forks already in the catalogue: [RustScan](https://github.com/Blockchains/RustScan),
  [naabu](https://github.com/Blockchains/naabu), [masscan](https://github.com/Blockchains/masscan),
  [zmap](https://github.com/Blockchains/zmap).
- New: [Smap](https://github.com/Blockchains/Smap) — a Shodan-backed,
  passive view of ports already observed on a host (no packet flood).
  Still limited to the verified host; a Shodan key is the operator's to
  provide and is never committed.

Open source can match "all ports on my machine" under permission. It
cannot honestly match internet-wide, always-on telemetry.

## Gap C — Org-wide attack-surface mapping and attribution

Already in the catalogue: OWASP Amass (passive intel), asnmap, dnsx,
uncover, cloud_enum, cloudlist, theHarvester, subfinder, certspotter,
and related DNS tools. Discovered names are inventoried; they are not
scanned unless they are the verified host.

New forks:

- [bbot](https://github.com/Blockchains/bbot) — recursive OSINT/ASM
  (certificate transparency, favicon/hash attribution, cloud, related
  names). Automatic use is the passive/safe subset against the verified
  registrable domain only. Recursive or aggressive modules are not
  auto-executed.
- [metabigor](https://github.com/Blockchains/metabigor) — org, ASN, and
  IP intelligence without a paid API key.
- [asn](https://github.com/Blockchains/asn) (nitefood) — ASN, netblock,
  RPKI, organisation, and related-prefix lookup.

Favicon-hash specialists such as FavFreak and fav-up were not forked:
they have not been pushed in the last 12 months. Maintained coverage is
bbot plus httpx's favicon hash, with uncover used only against the
verified host.

This gets close to org and netblock attribution and to finding likely
shadow-IT names. It does not replace commercial subsidiary graphs,
legal-entity attribution, or a team that vets each related asset.

## Owner-scoped breach monitoring (no API key required)

For **one domain the user owns**, default `hackers.college`, the
weekly monitor runs against free public sources. No repository secret
is required for the job to run.

First-party runner: [`scripts/owner_breach_monitor.py`](../scripts/owner_breach_monitor.py)
(the previous [`scripts/hibp_domain_monitor.py`](../scripts/hibp_domain_monitor.py)
path is a thin wrapper). Scheduled workflow:
[`.github/workflows/owner-breach-monitor.yml`](../.github/workflows/owner-breach-monitor.yml)
(weekly on Monday 09:00 UTC, plus manual dispatch). The scheduled
allowlist is `hackers.college` only.

### What runs with no key

1. **Have I Been Pwned public catalogue** —
   `GET https://haveibeenpwned.com/api/v3/breaches?Domain=hackers.college`.
   No key. This lists published breaches that name hackers.college as
   the *breach source* (the organisation that was breached), not every
   third-party breach that might contain an `@hackers.college` address.
2. **XposedOrNot public catalogue** —
   `GET https://api.xposedornot.com/v1/breaches?domain=hackers.college`.
   No key. Same kind of source-domain catalogue, used as a second
   public index.
3. **RansomLook leak-site search** —
   `GET https://www.ransomlook.io/api/search?q=hackers.college`.
   No key. Reports public ransomware leak-site posts that mention the
   domain. Magnet links and dump pointers are discarded.

These three always run. As of 29 November 2026 (Europe/London) they
returned no catalogue entries and no leak-site mentions for
hackers.college, which is the expected quiet baseline.

`api.ransomware.live` was evaluated as another leak-site source. Its
documented victim-search path was not reliably available (HTTP 404 /
HTML) from this environment on 29 November 2026, so it is not called.

### Optional: owner-supplied addresses (still no key)

To learn whether *your own* `@hackers.college` addresses appeared in
third-party breaches (Adobe, LinkedIn, and similar), supply those
addresses yourself. They are checked with XposedOrNot's keyless
`GET /v1/check-email/{email}` endpoint (documented free tier: 2
requests/second, 25/hour, 100/day per IP — enough for a weekly
allowlist). Addresses that are not on the allowlisted domain are
rejected and are not queried.

Set repository secret `OWNER_EMAIL_ALLOWLIST` to a comma-separated
list of those addresses (see `.env.example`). Locally you can pass
`--emails-file` or the same environment variable. Do not commit the
list. The monitor records only how many of the supplied addresses
were checked, how many appeared in named breaches, and the breach
name counts. Local-parts are never written to logs or artifacts.

Without this secret the weekly job still runs; it just skips the
email check.

### Optional upgrade: HIBP domain search

If you later set repository secret `HIBP_API_KEY` *and* verify
hackers.college in your Have I Been Pwned account, the monitor also
calls official HIBP domain search. That still returns only aggregate
breach names and account counts. The key is not required; without it
the optional source is skipped and the free sources still run.

### Output and what this is not

Output is aggregate: catalogue breach names, leak-site mention
titles, account counts per breach name, and a diff against the
previous summary. Email local-parts, addresses, passwords, magnet
links, and raw API payloads are not logged or committed.

This does **not** use stealer logs, paste dumps, DeHashed, h8mail, or
any other leak-harvesting tool. It is not a substitute for Bitsight,
CrowdStrike, or UpGuard credential feeds.

## Honesty compared with commercial platforms

| Commercial capability | How close open source gets |
| --- | --- |
| Managed continuous monitoring | Repeated verified-owner scans + diff + notify, or self-hosted reNgine / DefectDojo. No managed 24/7 SOC. |
| Internet-wide / all-port telemetry | Full 65,535-port scan of a *proven-owned* host, plus passive Smap/uncover. Not a Censys or Xpanse internet census. |
| Org-wide ASM and attribution | Amass, bbot, metabigor, asn, CT, cloud_enum — strong OSINT. Weak on vetted legal-entity / subsidiary graphs. |
| Proprietary leaked-credential feeds | Free public catalogues and leak-site search for the owned domain, plus optional checks of owner-supplied addresses (XposedOrNot, no key). Official HIBP domain search remains an optional upgrade. Not a substitute for Bitsight, CrowdStrike, or UpGuard feeds. |

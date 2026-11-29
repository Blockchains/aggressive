# Port Aggressive.ai to Build

Build chat: https://grok.com/c/33b95027-5cba-4ef1-b26e-aafdfde83558

This repository is the source to import or match: https://github.com/Blockchains/aggressive

Live preview (GitHub Pages): https://blockchains.github.io/aggressive/

Internal visualiser demo (noindex): https://blockchains.github.io/aggressive/demo/

Do not start from a blank app. Import or faithfully match this repo, then publish to the already-connected custom domain https://aggressive.ai.

## Product shape

- Positioning: “Find what attackers see before they do.” Built to be the sharpest public-surface audit for SMBs and MSPs, and the single most comprehensive automated scan you can run on a host you own.
- No-login public scan on `/` (passive, CORS-friendly public APIs only).
- Signed-in operators prove ownership (DNS TXT `aggressive-verify=<token>` or `/.well-known/aggressive-verify.txt`). Proof is re-checked before every full scan. Consent is required. Rate limit: one full scan per domain per 6 hours, three per account per day.
- One **Run full scan** button. There are no add-on modules and nothing to select. The automatic, non-destructive catalogue in `data/tools.json` is queued. Tools that do not apply (no WordPress, no Kubernetes, no cloud role, no linked repo) auto-skip. Tools marked `tier: "pentest"`, `gated: true`, or `requires_authorization: true` (sqlmap, commix, and the other exploit-validation tools) are isolated from this path: they are never auto-executed and appear as skipped, with the reason.
- Live visualiser while the full scan runs (Three.js globe with a 2D fallback, 60fps, no horizontal scroll from 320px, honours `prefers-reduced-motion`). Stream job progress from Actions via the backend (`GET /api/scans/:id`). Findings flare by severity, with a terminal feed, input/output stream, animated risk score, and a finish sequence that resolves into the report.
- One merged, deduplicated, prioritised report (severity, evidence, copy-paste fixes). Export Markdown, JSON, print-to-PDF.
- `/tools` is informational only.
- `/coverage` is the framework coverage matrix (OWASP WSTG v4.2, API Top 10 2023, ASVS 4.0.3 L1/L2 external checks, CIS Controls v8, NIST CSF 2.0 external outcomes, ATT&CK Reconnaissance and Initial Access). Source: `data/coverage.json`.
- `/demo/` is an internal, noindex walk-through with labelled sample data. Keep it off the sitemap and out of production nav, or protect it.
- `/pentest/` is the Advanced Pentest tier: permission-only exploit validation for verified owners. It stays dark and unavailable until the owner completes a signed scope-and-authorization agreement. There is no one-click exploit button. See `docs/pentest-authorization.md` and `/pentest/authorization-template.md`.
- `/compare`, `/pricing`, `/msp`, `/login`, `/app`, `/terms`.
- Scout is free. Watch $29 / domain / month and Command $99 / month for 10 domains, then $8 each, are **starter figures** — keep them in one config and confirm before taking payment.

## Backend the static Pages demo cannot do

Put secrets only in Build env or Actions secrets. Never in the browser bundle.

- `GET/POST /api/auth/github` and `POST /api/auth/magic` — httpOnly session cookie. No OAuth client secret in the page.
- `POST /api/active/scan` — requires session, consent, ownership re-check, rate limit, then `repository_dispatch` type `verified-full-scan` using `ACTIVE_SCAN_DISPATCH_TOKEN` (Actions secret / Build env only).
- `GET /api/scans/:id` — progress for the visualiser.
- `GET /api/visits` — durable visitor counter. Seed `BASE_VISITS = 0`. The number must never reset and only ever add. Hide the counter rather than invent a figure. No `/traffic` page. Footer label `Visitors: N`.
- Mail for magic links and monitoring alerts. If mail is not connected, say so honestly; never pretend a message was sent.
- Store full-scan reports privately. Do not rely on public Actions logs.

The workflow is `.github/workflows/verified-full-scan.yml`. It fans out by category (including identity, js-analysis and threat-intel). Safe defaults only. First-party detectors in `scripts/detectors.py` cover CSP/clickjacking, host-header reflection, a short open-redirect probe, exposed `.git`/`.env`/backups, DNS AXFR, service banners, IPv6 HTTPS, OIDC/OAuth/SAML discovery, SMTP STARTTLS and JWT decode. Do not enable exploit, injection, smuggling, cache-poisoning, credential, or brute-force tools. Do not add a pentest category to this matrix. `scripts/run_category.py` hard-skips any tool with `gated`, `requires_authorization`, or `tier: "pentest"`.

The automatic catalogue in `data/tools.json` is queued in one Run full scan. Tools auto-skip when they do not apply or have no non-destructive mode. Gated pentest tools are never auto-executed. Items that cannot be done safely are listed on `/coverage` and in `data/coverage.json` under `cannot_do_safely`.

## Advanced Pentest (permission only)

Build this as a consent-gated engagement, not as an automatic scan button. The `/pentest/` page and the agreement template ship in this repo; the backend work is Build's.

Until an owner completes authorization, the tier stays dark and unavailable in the product.

Build needs:

- **Per-engagement authorization record storage** — `engagement_id`, owner account, verified hosts and ranges, allowed test types, time window, rate limits, emergency-stop contact, signed-agreement id and content hash, status (`draft` / `authorized` / `active` / `paused` / `expired` / `revoked`).
- **Signed-agreement capture** — store the exact signed text of `/pentest/authorization-template.md` (filled in), the signer identity, and a timestamp. A pre-ticked box or ordinary full-scan consent is not enough. The operator must affirm: *I authorize these tests on assets I own or control.* Scope changes require a new signature.
- **Scope config** — testers can see only the signed targets, allowed test types, window and rate limits. Work outside that scope is blocked.
- **Isolation of pentest tools behind the authorization check** — tools with `tier: "pentest"`, `gated: true`, or `requires_authorization: true` in `data/tools.json` must not be callable from `POST /api/active/scan`, the public scan, or `verified-full-scan`. After authorization they are for an authorized tester to run manually under the engagement, not a one-click auto-fire from the safe scan path.
- **Audit log** — who started, paused, stopped, or exported; which scoped asset; which tool; when; and the outcome. Keep this private, not in public Actions logs.
- **Ownership re-check** — reuse DNS TXT / `/.well-known/aggressive-verify.txt`. Re-verify before the engagement opens and before tester work. Failed proof, expiry, revocation, or an emergency stop returns the tier to dark.

Findings are not final until a human tester has validated them. The safe automatic verified-owner scan stays non-destructive: orchestration platforms are not auto-executed, and a full 65,535-port scan remains permissioned.

## SEO and domain

Keep the SEO already shipped on aggressive.ai: apex canonical, `og:url`, `og:image` at `https://aggressive.ai/og.jpg`, twitter tags, WebSite and Organization JSON-LD, `robots.txt` with a Sitemap line, `sitemap.xml` of all public routes (including `/pentest/`, not `/demo/`), `/favicon.ico` 200, unique title and description per route. After port, retarget every canonical, og:url, sitemap and robots line from `https://blockchains.github.io/aggressive/` to `https://aggressive.ai/`. Clean routes (`/pricing` not `/pricing.html`) are preferred on Build. Update `/og.jpg` if it still says only “SURFACE AUDIT” so it matches the new headline.

Mobile-native from 320px, no horizontal scroll, empty inputs with grey hint text, no filler copy.

**Leave Domain settings unchanged.**

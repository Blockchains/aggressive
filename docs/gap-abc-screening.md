# Tool screening — 29 November 2026 (Europe/London)

Malware and quality screen for forks added to close continuous
monitoring, full-port discovery, and org-wide attack-surface gaps.
Metadata only: GitHub API, OpenSSF Scorecard where published, and
public advisories. The tools were not executed against live targets.

All nine repositories are well-known, actively maintained (push within
the last 12 months), have a documented SPDX licence, and are not typo
squats. Published advisories are ordinary product CVEs, not evidence
that the upstream is malicious. Orchestration platforms are catalogued
but not auto-executed on GitHub Actions.

| Tool | Upstream | Stars (29 Nov 2026) | Licence | Last push (UTC) | Scorecard | Advisories | Decision |
| --- | --- | ---: | --- | --- | --- | --- | --- |
| reNgine | yogeshojha/rengine | 8966 | GPL-3.0 | 2026-11-20 | 5.0 (policy present; token permissions weak) | 8 historical web-app CVEs, last 2025-02 | Fork. Platform, not automatic. |
| Osmedeus | j3ssie/osmedeus | 6677 | MIT | 2026-11-25 | not published | 1 critical XSS-to-RCE in the web UI, 2024-11, disclosed | Fork. Platform, not automatic. |
| reconFTW | six2dez/reconftw | 8421 | MIT | 2026-11-02 | 5.4, Maintained 10 | 1 historical RCE in subdomain handling, 2023-10 | Fork. Platform, not automatic. |
| notify | projectdiscovery/notify | 1625 | MIT | 2026-11-26 | 6.3, Code-Review 10 | 0 | Fork. Alert transport, not a scan check. |
| DefectDojo | DefectDojo/django-DefectDojo | 5296 | BSD-3-Clause | 2026-11-29 | 6.4, Code-Review 10 | Many medium issues typical of a long-lived VMS | Fork. Platform, not automatic. |
| Smap | s0md3v/Smap | 3319 | AGPL-3.0 | 2026-08-15 | not published | 0 | Fork. Passive, verified-host only. |
| bbot | blacklanternsecurity/bbot | 11275 | AGPL-3.0 | 2026-11-29 | not published | 10 module path-traversal/SSRF issues in 2026, disclosed | Fork. Passive/safe subset may be automatic-eligible; recursive modules are not. |
| metabigor | j3ssie/metabigor | 1879 | MIT | 2026-08-08 | 1.7 (small Go CLI, no CI) | 0 | Fork. OSINT lookups, automatic-eligible. |
| asn | nitefood/asn | 1956 | MIT | 2026-10-02 | not published | 0 | Fork. ASN/org lookups, automatic-eligible. |

## Considered and not forked

- pry0cc/axiom — last push 2024-09-30, older than 12 months.
- ArcherySec/archerysec — last push 2025-06-11, older than 12 months.
- elceef/dnstwist — last push 2025-04-15, older than 12 months.
- devanshbatham/FavFreak, pielco11/fav-up — stale; favicon hashing is covered by maintained bbot and httpx.
- UnaPibaGeek/ctfr — stale; certspotter already covers CT.
- hakluke/hakoriginfinder — no documented SPDX licence.
- 1N3/Sn1per — exploit-automation platform, out of scope.
- intelowlproject/IntelOwl — threat-intel platform; left out of this pass (proprietary-feed gap, not these three).
- Leaked-credential harvesters (h8mail, DeHashed clients, stealer-log scrapers) — not considered. Owner-scoped monitoring uses public breach catalogues, RansomLook leak-site search, optional owner-supplied addresses via XposedOrNot, and optional official HIBP domain search.

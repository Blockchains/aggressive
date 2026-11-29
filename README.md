# Aggressive.ai

Find what attackers see before they do. A verified-owner threat-intel and attack-surface scan for SMBs and MSPs.

Live preview: https://blockchains.github.io/aggressive/

This is the source to port to the connected custom domain https://aggressive.ai (see [PORT-TO-BUILD.md](PORT-TO-BUILD.md)).

The public scan is passive and needs no login. The full catalogue runs only after the operator signs in, proves they own the host, accepts the terms, and the server re-checks that proof. There is no module picker. Tools that do not apply, or that have no non-destructive mode, are skipped. The automatic scan is a posture report, not a penetration test and not exploit validation. A separate Advanced Pentest engagement exists only with a signed authorization.

Internal visualiser demo (noindex, sample data): https://blockchains.github.io/aggressive/demo/

Tool catalogue (informational): https://blockchains.github.io/aggressive/tools.html

Coverage matrix (framework controls to tools): https://blockchains.github.io/aggressive/coverage.html

Continuous monitoring, permissioned full-port discovery, org-wide mapping, and owner-scoped breach monitoring for hackers.college (free no-key sources; a HIBP API key is optional): [docs/continuous-monitoring.md](docs/continuous-monitoring.md).

Advanced Pentest (permission only, signed authorization required): https://blockchains.github.io/aggressive/pentest/

Forks of screened open-source tools live under the Blockchains GitHub user account and are listed in `data/tools.json`. Gated exploit-validation tools are catalogued for authorized testers and are never auto-executed. Do not run untrusted tool code on a developer workstation; the verified-owner workflow runs on GitHub Actions with safe defaults.

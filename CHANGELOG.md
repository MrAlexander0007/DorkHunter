# Changelog

## v5.0.0 — 2026-12-14
- Added X (Twitter) engine: 30 dorks — target mentions, bug bounty
  tips hashtags (#bugbountytips, #BugBounty, #InfoSec, #OSINT…),
  platform and disclosed-report searches.
- Added News engine: 24 dorks — Google/Bing News breach, hack,
  ransomware, CVE, exploit and bug bounty coverage, plus security
  press (The Hacker News, BleepingComputer, SecurityWeek, Dark
  Reading, The Record).
- Total: 367 dorks across 9 engines.

## v4.0.0 — 2026-12-14
- API results now render first and readable in the HTML/Markdown
  report (Shodan hosts, GitHub repos) instead of raw JSON at the
  bottom.

## v3.2.0 — 2026-12-14
- Fixed GitHub JSON/YAML query returning HTTP 422 (split into two
  queries).
- Added `--check-keys` to verify API keys without spending credits.

## v3.0.0 — 2026-12-14
- Added Bing, Censys, FOFA and ZoomEye as full engines, each in its
  own syntax. 312 dorks.

## v2.0.0 — 2026-12-14
- Expanded to 227 dorks: sensitive data, SQLi/XSS/SSRF/LFI/RCE-prone
  parameters, admin access, origin-IP hunting, exposed DevOps and
  databases. Added `--favicon`, `--only`, `--grep`.

## v1.0.0 — 2026-12-14
- First release: 66 Google/GitHub/Shodan dorks, clickable HTML
  report, optional Shodan/GitHub API results, authorization gate,
  stdlib-only Python.

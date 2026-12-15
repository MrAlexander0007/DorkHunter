# DorkHunter 🎯

![DorkHunter](banner.png)

**One target domain in → 367 ready-to-click dorks across 9 engines out,
plus real Shodan + GitHub API results in one report.**

DorkHunter is a bug bounty recon tool. You type a single target
(`target.com`) and it auto-fills every dork with that target — Google,
GitHub, Shodan, Bing, Censys, FOFA, ZoomEye, X (Twitter) and News —
then generates a clean HTML report you can click through.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-green)
![License](https://img.shields.io/badge/license-MIT-green)

---

## Why use DorkHunter?

Manual dorking is slow and easy to mess up:

- You copy-paste the target into dozens of queries, one engine at a time.
- Every engine has different syntax — `site:` on Google, `hostname:` on
  Shodan, `domain="..."` on FOFA, hashtags on X. One wrong operator and
  the dork silently returns nothing.
- You forget whole categories: origin-IP hunting, exposed DevOps,
  SQLi-prone parameters, leaked secrets on GitHub, breach news.

DorkHunter fixes that:

- **One command** generates **367 dorks in 9 engines**, each in that
  engine's correct syntax, with your target already filled in.
- **Real API results, not just links:** with a Shodan API key and/or
  GitHub token, it fetches live results and puts them at the **top**
  of the report — readable, not buried raw JSON.
- **Origin-IP hunting built in:** cert/SSL dorks minus CDN providers,
  plus `--favicon` computes the Shodan favicon hash for you.
- **Zero install:** pure Python standard library. No `pip install`,
  works on Python 3.10+.
- **Safe by design:** authorization confirmation gate, API keys stay in
  a local `.env` file, credit limits protect your Shodan balance, and
  GitHub results store URLs only — never secret values.

## What it generates

| Engine | Dorks | What it finds |
|---|---|---|
| Google | 91 | Subdomains, dev/staging, sensitive files (.env, config, backups, logs), SQLi/XSS/SSRF/LFI/RCE-prone parameters, DB errors, admin panels (wp-admin, cPanel, phpMyAdmin, Jira, GitLab, Jenkins, Grafana, VPN, OWA), API/Swagger/GraphQL, cloud buckets, disclosed reports |
| GitHub | 51 | Code mentioning the target, .env/.npmrc/.dockercfg, wp-config, SSH/PEM keys, Stripe/Slack/Firebase-type secrets near the target, Terraform state, kubeconfig, CI secrets, internal hostnames |
| Shodan | 76 | Hosts, certs, origin-IP (cert CN/SSL/HTML minus Cloudflare/Akamai/Fastly), exposed DevOps (Docker, Kubernetes, etcd, Prometheus, Jupyter, Jenkins, Grafana, Kibana), databases (Mongo, Redis, Elastic), RDP/SMB/VNC, expired certs, favicon hash |
| Bing | 24 | Same hunting categories in Bing syntax — Bing often indexes pages Google dropped |
| Censys | 20 | Cert names/CN, origin-IP minus Cloudflare ASN, DevOps titles, database ports, expired certs |
| FOFA | 26 | `domain=` / `cert=` / `title=` / `port=` syntax, origin-IP minus Cloudflare, 401/403 surfaces |
| ZoomEye | 18 | Hostname/SSL/title/app/port syntax, origin-IP minus Cloudflare |
| X (Twitter) | 30 | Target mentions, bug bounty tips hashtags (#bugbountytips, #BugBounty, #InfoSec, #OSINT…), platform and disclosed-report searches |
| News | 24 | Google/Bing News: data breach, hack, ransomware, CVE, exploit, bug bounty coverage + security press (The Hacker News, BleepingComputer, SecurityWeek, Dark Reading, The Record) |
| Extra | 7 | crt.sh, urlscan, Wayback CDX (incl. juicy filter), DuckDuckGo, DNSDumpster, SecurityTrails |

## Install

```bash
git clone https://github.com/MrAlexander0007/DorkHunter.git
cd DorkHunter
```

That's it. No dependencies to install. Python 3.10 or newer.

> Windows/WSL users: see [DOWNLOAD-AND-RUN.md](DOWNLOAD-AND-RUN.md)
> for a step-by-step download, unzip and first-run guide.

## How to use

```bash
# Full run on an authorized target (dorks + API results + favicon hash)
python3 dorkhunter.py target.com --authorized --favicon

# Links only (no API calls, no credits spent)
python3 dorkhunter.py target.com --authorized --links-only

# One engine only
python3 dorkhunter.py target.com --authorized --only shodan
python3 dorkhunter.py target.com --authorized --only x --links-only
python3 dorkhunter.py target.com --authorized --only news --links-only

# Filter dorks by keyword
python3 dorkhunter.py target.com --authorized --grep admin
python3 dorkhunter.py target.com --authorized --grep origin
python3 dorkhunter.py target.com --authorized --grep sql

# Verify your API keys (spends no credits)
python3 dorkhunter.py --check-keys
```

Every run creates `output/target.com-<date-time>/` containing:

- `report.html` — the main report. **API results first**, then all
  dorks grouped by engine with **Search** and **Copy** buttons and a
  live filter box.
- `report.md` — same content in Markdown.
- `dorks.json` — all dorks as JSON (for your own tooling).
- `results.json` — raw Shodan/GitHub API results.

### API keys (optional, recommended)

Without keys, every dork is a clickable link. With keys, Shodan and
GitHub results are fetched automatically.

1. Shodan key: https://account.shodan.io (a subscription gives monthly
   query credits; DorkHunter uses 5 per run by default,
   `--shodan-limit` to change).
2. GitHub token (optional): GitHub → Settings → Developer settings →
   Personal access tokens → Tokens (classic) → Generate. No scopes
   needed for public code search.

```bash
cp .env.example .env
nano .env
```

```
SHODAN_API_KEY=your_real_key_here
GITHUB_TOKEN=your_token_here
```

Keys live only in your local `.env` (already in `.gitignore`).
**Never commit or share your keys.**

### Why are Google/Bing/FOFA results links, not auto-fetched?

Google and Bing block scraping and prohibit it in their terms —
auto-fetching 91 Google dorks gets your IP captcha-walled fast.
FOFA/Censys/ZoomEye need their own separate API keys. So those engines
give you one-click **Search** links, while Shodan and GitHub (proper
APIs) return real data automatically.

## Results / Proof of Concept

See [POC.md](POC.md) for a real run with real results — command,
terminal output, report screenshot, and honest triage
(including a 0-findings verdict).

![DorkHunter report](report.png)

## Safety & ethics

- **Authorized targets only.** The tool asks you to confirm
  authorization. Only test domains you own or that are explicitly in
  scope of a bug bounty / VDP program. Always read the program policy
  first and copy the exact in-scope assets.
- A dork hit is a **lead, not a vulnerability**. Verify manually,
  inside scope, with minimal proof.
- Found an exposed secret on GitHub? **Do not use it.** Report it
  through the program.
- Found an origin-IP candidate? Confirm that IP/host is in scope
  before testing it directly. Mainnet/production assets are out of
  scope in many programs even when testnet is in scope.
- Findings are never auto-confirmed by this tool.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Roadmap

- Subdomain-takeover fingerprint dorks (dangling CNAME services)
- Mobile app dorks (APK/IPA, Firebase, app secrets)
- FOFA/Censys API support for users who have those keys
- Export to Burp/HackerOne report helpers

## Support DorkHunter ☕

If DorkHunter helped your recon, you can support its development:

[![PayPal](https://img.shields.io/badge/PayPal-Donate-blue?logo=paypal)](https://www.paypal.com/donate/?business=bhargavkalla1%40gmail.com&currency_code=USD) [![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-mralexander-yellow?logo=buymeacoffee)](https://buymeacoffee.com/mralexander)

- **PayPal:** bhargavkalla1@gmail.com — [Donate via PayPal](https://www.paypal.com/donate/?business=bhargavkalla1%40gmail.com&currency_code=USD)
- **Buy Me a Coffee:** [buymeacoffee.com/mralexander](https://buymeacoffee.com/mralexander)

Every coffee funds more dorks, more engines, and more testing. Thank you! 🙏

## License

MIT — see [LICENSE](LICENSE).

---

Built for bug bounty hunters who dork first and ask questions later —
responsibly. 🎯

---

**Created by Alexander** (Bhargav Subrahmanyam) — Cyber Security Engineer,
Bug Bounty Hunter, SOC Analyst.

[![LinkedIn](https://img.shields.io/badge/LinkedIn-bhargavinfo-blue)](https://www.linkedin.com/in/bhargavinfo/)

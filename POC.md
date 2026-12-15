# DorkHunter — Proof of Concept (real run)

A real DorkHunter run, step by step, with real results.
Target used with authorization: `testnet.ticko.xyz`
(Ticko Testnet Web bug bounty program on HackenProof — scope is only
`https://testnet.ticko.xyz`; mainnet assets are out of scope and were
not tested.)

## Step 1 — Add API keys (local only)

```bash
cp .env.example .env
nano .env
```

```
SHODAN_API_KEY=your_real_key_here
GITHUB_TOKEN=your_token_here
```

Keys stay in the local `.env` file. Never commit or share them.

## Step 2 — Verify keys (spends no credits)

```bash
python3 dorkhunter.py --check-keys
```

## Step 3 — Run DorkHunter

```bash
python3 dorkhunter.py testnet.ticko.xyz --authorized --favicon
```

## Step 4 — Real output

```
Favicon hash: -1850148895

Target: testnet.ticko.xyz (root: ticko.xyz)
Dorks generated: 315 total  Google=91  Github=50  Shodan=79  Bing=24
Censys=20  Fofa=26  Zoomeye=18  Extra=7

Running Shodan API (5 queries = 5 credits)...
  [shodan] Hosts for target             total=2
  [shodan] Exact host                   total=0
  [shodan] SSL cert for target          total=2
  [shodan] SSL text mentions target     total=4
  [shodan] HTTP title / page mentions   total=0

Running GitHub API (10 queries)...
  [github] Any code mentioning target   total=18
  [github] Target in config files       total=0
  [github] Target in env files          total=0
  [github] Password near target         total=3
  [github] API key near target          total=0
  [github] Secret near target           total=3
  [github] Token near target            total=9
  [github] AWS keys near target         total=0
  [github] Private key near target      total=0

Report ready:
  HTML : output/testnet.ticko.xyz-<date-time>/report.html
  MD   : output/testnet.ticko.xyz-<date-time>/report.md
  JSON : output/testnet.ticko.xyz-<date-time>/dorks.json
  API  : output/testnet.ticko.xyz-<date-time>/results.json
```

## Step 5 — Open the report

```bash
explorer.exe output   # WSL: opens the folder in Windows Explorer
```

Open `report.html`. API results are at the top; below them, every
dork has a **Search** button (live results on that engine) and a
**Copy** button, plus a filter box (try `admin`, `origin`, `env`).

![DorkHunter report](report.png)

## Step 6 — Triage the results (honest verdict)

| Source | Result | Verdict |
|---|---|---|
| Shodan hosts | 2 hosts, AWS EC2 Tokyo, port 443, no known vulns | Root-domain hosting intel. Mainnet side — out of scope, not tested |
| Shodan exact host | `testnet.ticko.xyz` total=0 | Testnet host not in Shodan |
| Shodan SSL | cert total=2, SSL text total=4 | Same AWS hosts; no exposed services found |
| GitHub mentions | 18 code mentions | Bug-bounty program-list repos mentioning the domain |
| GitHub password/secret/token near target | 3 / 3 / 9 | Noise — words in program-list files, **no leaked secrets** |
| GitHub env/config/AWS/private key | 0 / 0 / 0 / 0 | Nothing exposed |

**Findings from this dork pass: 0.** That is a valid result.
Dorking is recon — it tells you where *not* to waste time, and the
clickable Google/X/News dorks in the report are the next manual step.

## Rules used in this POC

- Authorized target only, program scope checked before running.
- A dork hit is a lead, not a vulnerability. Verify manually,
  inside scope, with minimal proof.
- Exposed secrets are reported, never used.
- Origin-IP candidates are tested only if confirmed in scope.

---

**Created by Alexander** (Bhargav Subrahmanyam)

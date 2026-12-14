# DorkHunter — Download & Run Guide (Alex's laptop, WSL)

DorkHunter is a **separate tool**. It does not need BountyHunter AI.
No pip install. Python 3.10+ is enough (your laptop has 3.10.12 — perfect).

---

## Step 1 — Download

Download `dorkhunter.zip` from the Muse chat (tap the attachment).

## Step 2 — Move it into WSL home

Open your WSL terminal (Ubuntu). If the zip is in Windows Downloads:

```bash
ls /mnt/c/Users/
cp /mnt/c/Users/<YourWindowsName>/Downloads/dorkhunter.zip ~/
cd ~
```

(Replace `<YourWindowsName>` with the folder name you saw in the `ls` output.
If you downloaded it directly inside WSL, just `cd ~`.)

## Step 3 — Unzip

```bash
cd ~
unzip -o dorkhunter.zip
cd dorkhunter
ls
```

You should see: `dorkhunter.py  README.md  DOWNLOAD-AND-RUN.md  .env.example  tests/`

If `unzip: command not found`:

```bash
sudo apt update && sudo apt install -y unzip
```

## Step 4 — Test run (no key needed)

```bash
python3 dorkhunter.py example.com --authorized --links-only
```

Expected output:

```
Target: example.com (root: example.com)
Dorks generated: 312 total  Google=91  Github=50  Shodan=76  Bing=24  Censys=20  Fofa=26  Zoomeye=18  Extra=7
Report ready:
  HTML : output/example.com-<date-time>/report.html
  ...
```

## Step 5 — Add your Shodan key (for real API results)

Get your API key from https://account.shodan.io
**Never paste the key in chat. It stays only on your laptop.**

```bash
cp .env.example .env
nano .env
```

Make it look like this (your real key, no spaces, no quotes):

```
SHODAN_API_KEY=your_real_key_here
GITHUB_TOKEN=
```

Save in nano: `Ctrl+O`, then `Enter`, then `Ctrl+X`.

GitHub token is optional. To add it later: GitHub → Settings →
Developer settings → Personal access tokens → Tokens (classic) →
Generate new token (no scopes needed for public code search).
Paste it after `GITHUB_TOKEN=` the same way.

Check your keys work (spends no credits):

```bash
python3 dorkhunter.py --check-keys
```

Expected: `SHODAN_API_KEY: OK  plan=...  query_credits=...`

## Step 6 — Run on your authorized target

Only targets you own or that are in bug bounty scope.

```bash
python3 dorkhunter.py target.com --authorized --favicon
```

- `--favicon` adds Shodan origin-IP favicon-hash dorks (one request to the target).
- With your Shodan key set, it also runs 5 Shodan API queries
  (5 query credits) and saves real results to `results.json`.
- Change the limit if you want: `--shodan-limit 18` (18 credits).

Useful filters:

```bash
python3 dorkhunter.py target.com --authorized --only shodan
python3 dorkhunter.py target.com --authorized --grep admin
python3 dorkhunter.py target.com --authorized --grep origin
python3 dorkhunter.py target.com --authorized --links-only
```

## Step 7 — Open the report

The report is in `output/target.com-<date-time>/report.html`.
From WSL, open the folder in Windows Explorer:

```bash
explorer.exe output
```

Then double-click the target folder → `report.html`.
Click **Search** on any dork to see live results. Use the filter box
on top to search inside the report (try: admin, origin, sql, env).

## Troubleshooting

| Problem | Fix |
|---|---|
| `can't open file '/home/alex/dorkhunter.py'` | You're in `~`, not the tool folder. Find it: `find ~ /mnt/c/Users -maxdepth 4 -name dorkhunter.py 2>/dev/null` then `cd` to the folder it shows (without `/dorkhunter.py`). If nothing prints, the zip isn't unzipped yet — find it with `find ~ /mnt/c/Users -maxdepth 3 -name 'dorkhunter*.zip' 2>/dev/null`, then Steps 2–3. |
| `unzip: command not found` | `sudo apt install -y unzip` |
| `python3: command not found` | `sudo apt install -y python3` |
| `No SHODAN_API_KEY set` | Step 5 — check `.env` is inside the `dorkhunter` folder, no spaces around `=` |
| Shodan `ERROR HTTP 401` | Key is wrong or copied with extra spaces — re-copy from account.shodan.io |
| GitHub `ERROR HTTP 401/403` | Token wrong/expired, or rate limit — wait, or run `--links-only` |
| Report won't open with `--open` in WSL | Use Step 7 (`explorer.exe output`) |
| `not a valid domain` | Type only the domain: `target.com`, not `https://target.com/login` (that also works, wildcards don't) |

## Rules

- Authorized targets only — the tool asks you to confirm.
- A dork hit is a lead, not a bug. Verify manually inside scope.
- Found an exposed secret on GitHub? **Do not use it.** Report it.
- Origin-IP candidate found? First confirm that IP/host is in scope
  before testing it.

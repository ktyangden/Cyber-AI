# bt-watchdog

Weekly security health check for .bt websites, with an AI-written report.
Pure Python 3.11+ standard library, so nothing to `pip install`.

## Option A: run on GitHub (Actions + Pages), no server needed

GitHub Actions runs the checks on a schedule (hourly quick check, full check every Monday 08:00 Bhutan time) and publishes the dashboard to GitHub Pages.

> ⚠️ **Read this first.** On normal GitHub plans (Free/Pro/Team) a Pages site is **public to the whole internet**, even when the repo is private. So by default the workflow publishes a **safe status page only** (up/down, speed, SSL days), with no findings, software versions or reports. Full details go to you by **Telegram and email**.
> Publish the full dashboard (`PAGES_MODE=full`) **only** with GitHub Enterprise Cloud and the Pages visibility set to **Private**.

### Steps
1. Create a new repo on GitHub (private recommended). Upload all files from this folder, including the hidden `.github` folder and `.gitignore`.
   - Easiest: `git init && git add . && git commit -m "bt-watchdog" && git branch -M main && git remote add origin https://github.com/<you>/<repo>.git && git push -u origin main`
   - Web upload also works: **Add file → Upload files** and drag in the folder contents. On a Mac, press `Cmd+Shift+.` in Finder to show the hidden `.github` folder.
2. **Settings → Pages → Build and deployment → Source: GitHub Actions.**
3. **Settings → Secrets and variables → Actions → Secrets.** Add what you use:
   | Secret | Needed for |
   |---|---|
   | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | instant alerts |
   | `ANTHROPIC_API_KEY` | AI weekly report (skipped if not set) |
   | `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM`, `MAIL_TO` | weekly email |
   | `SITES_TOML` *(optional)* | paste your whole site list here to keep it out of the repo; otherwise `sites.toml` is used |
4. *(Optional)* **Variables** tab: `PAGES_MODE` = `public` (default) or `full`; `ANTHROPIC_MODEL`.
5. **Actions → bt-watchdog → Run workflow** to test it now. Your status page appears at `https://<you>.github.io/<repo>/`.

### Good to know
- History (baselines, past runs, alert state) is stored in the **Actions cache**, never in git. If the cache is cleared, the next run starts a new baseline.
- GitHub scheduled runs can start a few minutes late. In repos with no commits for 60 days, GitHub pauses scheduled runs; re-enable them in the Actions tab.
- **Public repos have public Action logs.** The logs only show which URLs were checked, not the findings, but a private repo is still safer.
- GitHub's runners are outside Bhutan. If a site blocks foreign IPs, it will show as "down" here; run that site from a local server instead (Option B).

## Option B: run on your own server
See the setup and cron sections below.

## What it checks
| Check | Severity examples |
|---|---|
| Uptime / speed | site down = CRITICAL, HTTP 4xx/5xx = HIGH |
| SSL | expired = CRITICAL, < 7 days = HIGH, < 21 days = MEDIUM, untrusted cert, old TLS |
| HTTP → HTTPS redirect | missing = MEDIUM |
| Security headers | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| Software versions | old PHP / Apache / nginx / WordPress / Joomla / Drupal = HIGH |
| Defacement | "hacked by"-style words = CRITICAL, big change vs baseline = HIGH |
| Email DNS | missing SPF / DMARC, SPF `+all`, DMARC `p=none` |
| Leaked files (only `permission = true`) | `.git`, `.env`, config/SQL backups, `server-status` = CRITICAL |

Each run is compared with the last one, so new problems are tagged `[NEW]` and fixed ones are counted.

## Setup
1. Edit `sites.toml` and add your sites. Set `permission = true` **only** when the owner has given written permission.
2. Pick an AI backend (optional; without one you get the plain report):
   ```bash
   export ANTHROPIC_API_KEY=sk-ant-...          # Claude API
   # export ANTHROPIC_MODEL=claude-sonnet-5-5   # optional
   # or a local model, no data leaves your server:
   # export LLM_PROVIDER=ollama OLLAMA_MODEL=llama3.1
   ```
3. Run it:
   ```bash
   python3 watchdog.py              # checks + AI report
   python3 watchdog.py --no-ai      # checks only
   python3 watchdog.py --dzongkha   # add a Dzongkha summary
   python3 watchdog.py --email      # also email it
   ```
   Reports are saved to `reports/report_YYYY-MM-DD.md`. History and baselines are kept in `watchdog.db`.

## Email
```bash
export SMTP_HOST=smtp.example.bt SMTP_PORT=587 SMTP_USER=... SMTP_PASS=...
export MAIL_FROM=watchdog@example.bt MAIL_TO=it-team@example.bt
```

## Telegram alerts (instant)
1. In Telegram, message **@BotFather** → `/newbot` → copy the token.
2. Add the bot to your IT group (or message it directly), then open
   `https://api.telegram.org/bot<TOKEN>/getUpdates` and copy the `chat.id` (group IDs start with `-`).
3. Set:
   ```bash
   export TELEGRAM_BOT_TOKEN=123456:ABC...  TELEGRAM_CHAT_ID=-100123456789
   ```
- `--telegram` sends CRITICAL and HIGH findings.
- Each problem is sent **once**, then again only every 24 h while it stays broken (`--resend-hours N`).
- When a problem is fixed, you get a ✅ RESOLVED message.
- `--quick` is a fast hourly mode: Telegram only, no AI, no report, no leak checks (so it never marks a leak as resolved).

## Schedule (cron)
```cron
# every hour: quick check + instant Telegram alerts
5 * * * *  cd /opt/bt-watchdog && . ./env.sh && /usr/bin/python3 watchdog.py --quick >> quick.log 2>&1
# Monday 08:00: full check + AI report by email + Telegram
0 8 * * 1  cd /opt/bt-watchdog && . ./env.sh && /usr/bin/python3 watchdog.py --email --telegram >> run.log 2>&1
```
(Put the `export` lines in `env.sh` and run `chmod 600 env.sh`.) Weekly `[NEW]` tags compare against the last *full* run, so hourly runs don't affect them.

## Dashboard
```bash
python3 dashboard.py                 # http://127.0.0.1:8080
```
It shows count tiles by severity, a site table (status, speed, SSL days, issue count, 20-run colour history), a page per site with all its findings, and past weekly reports. It is read-only.
To open it to your office network, set a login and put it behind HTTPS (nginx/caddy):
```bash
DASH_USER=admin DASH_PASS='long-random-pass' python3 dashboard.py --host 0.0.0.0 --port 8080
```
Run it as a service with systemd so it starts on boot.

Static export (any static host):
```bash
python3 dashboard.py --export site/            # full details: keep private
python3 dashboard.py --export site/ --public   # safe public status page
```

## First run
The first run saves each homepage as the "good" baseline. After a planned redesign, accept the new page as good:
```bash
python3 watchdog.py --reset-baseline https://www.example.bt
```

## Exit codes
`0` = no critical problems, `2` = at least one CRITICAL (useful for alerting), `1` = config error.

## Rules
- Only scan sites you own or have **written** permission for. Without permission, only public, passive checks run.
- No brute force, no exploits, no crawling. Leak checks request 5 paths, 0.5 s apart.
- For national-level incidents, contact BtCIRT (GovTech).

## Next ideas
- Screenshot diff with Playwright
- CVE lookup against the NVD API instead of fixed version rules
- Safe Browsing / blacklist check
- Per-site owner chat IDs (alert each partner only about their own site)

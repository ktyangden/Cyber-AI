# bt-watchdog

Weekly security health check for .bt websites, with an AI-written report.
Pure Python 3.11+ standard library, so nothing to `pip install`.

## Option A: run on GitHub Actions, no server needed

GitHub Actions runs the checks on a schedule and sends everything to your Telegram bot. Nothing is published on the web.
- **Every hour:** quick check, Telegram alerts for CRITICAL/HIGH problems only.
- **Every Monday 08:00 Bhutan time:** full check, alerts, then the full weekly report to Telegram.

### Steps
1. Push this folder to a GitHub repo (private recommended), including the hidden `.github` folder.
2. **Settings → Secrets and variables → Actions → Secrets.** Add:
   | Secret | Needed for |
   |---|---|
   | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | alerts + weekly report (required) |
   | `ANTHROPIC_API_KEY` *(optional)* | AI-written summary at the top of the report |
   | `NVD_API_KEY` *(optional)* | faster vulnerability (CVE) lookups; free at nvd.nist.gov/developers/request-an-api-key |
   | `IPINFO_TOKEN` *(optional)* | more hosting lookups per month; free at ipinfo.io (not needed for a few sites) |
   | `SITES_TOML` *(optional)* | paste your whole site list here to keep it out of the repo; otherwise `sites.toml` is used |
3. *(Optional)* **Variables** tab: `ANTHROPIC_MODEL`.
4. **Actions → bt-watchdog → Run workflow** (mode `full`) to test it now. The report should arrive in Telegram within a minute or two.

### Ask the bot for reports
Send these to your bot in Telegram (with or without `/`):
| Command | Reply |
|---|---|
| `report` | the latest full report |
| `status` | one line per site from the latest check (up/down, speed, SSL days, worst problem) |
| `check` | runs a fresh full check now; the report arrives a few minutes later |
| `help` | the list of commands |

The `bt-watchdog bot` workflow looks for new messages **every 5 minutes**, so replies take about 5–15 minutes (GitHub can start scheduled runs late). Only the chat in `TELEGRAM_CHAT_ID` gets answers; messages from anyone else are ignored. On a public repo these runs are free; on a private repo they use about 9,000 Actions minutes a month, more than the free 2,000, so slow the schedule in `.github/workflows/bot.yml` there.

### Good to know
- History (baselines, past runs, alert state) is stored in the **Actions cache**, never in git. If the cache is cleared, the next run starts a new baseline.
- A CRITICAL finding does not fail the run; it is sent to Telegram instead. A red run means something else broke: open its log.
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
| Defacement | "hacked by"-style words = CRITICAL, big change vs baseline = HIGH; the report lists the text that was added and removed |
| Known vulnerabilities (CVEs) | exact software versions the site reveals are looked up in the US NVD database; worst CVSS ≥ 7 = HIGH, ≥ 4 = MEDIUM (cached 7 days) |
| Hosting | IP address, hosting company, country/city (Bhutan or abroad), and any CDN / website firewall / load balancer in front (Cloudflare, CloudFront, Akamai, F5, Imperva, …) |
| Uptime % and speed trend | from saved history: % up over the last 7 days, average speed, and faster/slower than the week before |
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
   python3 watchdog.py --telegram   # send alerts + the full report to Telegram
   ```
   Reports are saved to `reports/report_YYYY-MM-DD.md`. History and baselines are kept in `watchdog.db`.

## Telegram (alerts + weekly report)
1. In Telegram, message **@BotFather** → `/newbot` → copy the token.
2. Add the bot to your IT group (or message it directly), then open
   `https://api.telegram.org/bot<TOKEN>/getUpdates` and copy the `chat.id` (group IDs start with `-`).
3. Set:
   ```bash
   export TELEGRAM_BOT_TOKEN=123456:ABC...  TELEGRAM_CHAT_ID=-100123456789
   ```
- `--telegram` sends CRITICAL and HIGH findings, then the full weekly report (split into several messages if it is long).
- Telegram is the only place reports are sent; they are also saved in `reports/`.
- Each problem is sent **once**, then again only every 24 h while it stays broken (`--resend-hours N`).
- When a problem is fixed, you get a ✅ RESOLVED message.
- `--quick` is a fast hourly mode: Telegram only, no AI, no report, no hosting or CVE lookups, no leak checks (so it never marks a leak as resolved).

## Schedule (cron)
```cron
# every hour: quick check + instant Telegram alerts
5 * * * *  cd /opt/bt-watchdog && . ./env.sh && /usr/bin/python3 watchdog.py --quick >> quick.log 2>&1
# Monday 08:00: full check + AI report to Telegram
0 8 * * 1  cd /opt/bt-watchdog && . ./env.sh && /usr/bin/python3 watchdog.py --telegram >> run.log 2>&1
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

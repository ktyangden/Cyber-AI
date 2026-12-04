#!/usr/bin/env python3
"""
bt-watchdog — weekly security health check for .bt websites.

Passive, light checks only. No brute force, no exploits, no crawling.
Python 3.11+ standard library only (no pip install needed).

Usage:
    python watchdog.py                       # run checks, AI report if key set
    python watchdog.py --no-ai               # plain report, no LLM
    python watchdog.py --telegram            # alerts + full report to Telegram
    python watchdog.py --reset-baseline URL  # accept current page as "good"
"""
from __future__ import annotations

import argparse
import datetime as dt
import difflib
import hashlib
import json
import os
import re
import socket
import sqlite3
import ssl
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from html.parser import HTMLParser
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("WATCHDOG_DATA", HERE))  # where db + reports live
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "watchdog.db"
REPORT_DIR = DATA_DIR / "reports"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SECURITY_HEADERS = {
    "strict-transport-security": ("medium", "HSTS missing: browsers may load the site over plain HTTP."),
    "content-security-policy": ("low", "CSP missing: weaker protection against injected scripts (XSS)."),
    "x-frame-options": ("low", "X-Frame-Options missing: site can be framed (clickjacking)."),
    "x-content-type-options": ("low", "X-Content-Type-Options missing."),
    "referrer-policy": ("info", "Referrer-Policy missing."),
}

DEFACE_WORDS = [
    "hacked by", "defaced by", "owned by", "h4ck", "hacked!!", "pwned by",
    "greetz", "cyber army", "was here", "security is just an illusion",
]

# Old-version hints. Extend as you learn. (product, regex on detected string, min safe major.minor)
OUTDATED_RULES = [
    ("PHP", r"php/(\d+)\.(\d+)", (8, 1)),
    ("Apache", r"apache/(\d+)\.(\d+)", (2, 4)),
    ("nginx", r"nginx/(\d+)\.(\d+)", (1, 24)),
    ("WordPress", r"wordpress (\d+)\.(\d+)", (6, 4)),
    ("Joomla", r"joomla!? (\d+)\.(\d+)", (5, 0)),
    ("Drupal", r"drupal (\d+)", (10,)),
]

# Only used when permission = true. (path, check-name, content test)
LEAK_PATHS = [
    ("/.git/HEAD", "Exposed .git folder", lambda b: b.lstrip().startswith(b"ref:")),
    ("/.env", "Exposed .env file", lambda b: re.search(rb"^[A-Z_]{3,}=", b, re.M) is not None and b"<html" not in b.lower()),
    ("/wp-config.php.bak", "Exposed WordPress config backup", lambda b: b"DB_PASSWORD" in b),
    ("/backup.sql", "Exposed SQL backup", lambda b: b"CREATE TABLE" in b or b"INSERT INTO" in b),
    ("/server-status", "Apache server-status page public", lambda b: b"Apache Server Status" in b),
]


# ----------------------------------------------------------------- data types
@dataclass
class Finding:
    severity: str
    check: str
    message: str


@dataclass
class SiteResult:
    name: str
    url: str
    owner: str
    up: bool = False
    status: int | None = None
    response_ms: int | None = None
    ssl_days_left: int | None = None
    tls_version: str | None = None
    tech: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity: str, check: str, message: str) -> None:
        self.findings.append(Finding(severity, check, message))

    @property
    def worst(self) -> str:
        if not self.findings:
            return "ok"
        return min((f.severity for f in self.findings), key=SEVERITY_ORDER.get)


# ------------------------------------------------------------------- helpers
class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self._skip = 0
        self.generator: str | None = None
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript"):
            self._skip += 1
        if tag == "title":
            self._in_title = True
        if tag == "meta":
            a = dict(attrs)
            if (a.get("name") or "").lower() == "generator" and a.get("content"):
                self.generator = a["content"]

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if not self._skip and data.strip():
            self.parts.append(data.strip())


def page_text(html: str) -> _TextExtractor:
    p = _TextExtractor()
    try:
        p.feed(html)
    except Exception:
        pass
    return p


def http_get(url: str, cfg: dict, max_bytes: int = 500_000):
    req = urllib.request.Request(url, headers={"User-Agent": cfg["user_agent"]})
    ctx = ssl.create_default_context()
    start = time.monotonic()
    try:
        resp = urllib.request.urlopen(req, timeout=cfg["timeout_seconds"], context=ctx)
        status = resp.status
    except urllib.error.HTTPError as e:  # 4xx/5xx still give us headers + body
        resp, status = e, e.code
    body = resp.read(max_bytes)
    ms = int((time.monotonic() - start) * 1000)
    headers = {k.lower(): v for k, v in resp.headers.items()}
    return status, headers, body, ms, resp.geturl()


def doh_txt(name: str) -> list[str]:
    """DNS TXT lookup over HTTPS (Cloudflare, then Google). Stdlib only."""
    for base in ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"):
        q = f"{base}?name={urllib.parse.quote(name)}&type=TXT"
        req = urllib.request.Request(q, headers={"Accept": "application/dns-json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.load(r)
            return ["".join(re.findall(r'"([^"]*)"', a["data"])) or a["data"].strip('"')
                    for a in data.get("Answer", []) if a.get("type") == 16]
        except Exception:
            continue
    raise RuntimeError("DNS lookup failed")


def version_tuple_below(found: tuple[int, ...], minimum: tuple[int, ...]) -> bool:
    return found[: len(minimum)] < minimum


# -------------------------------------------------------------------- checks
def check_ssl(host: str, r: SiteResult, cfg: dict) -> None:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=cfg["timeout_seconds"]) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
                r.tls_version = s.version()
    except ssl.SSLCertVerificationError as e:
        r.add("high", "ssl", f"Certificate not trusted: {e.verify_message}.")
        return
    except Exception as e:
        r.add("high", "ssl", f"HTTPS connection failed: {e.__class__.__name__}: {e}")
        return

    expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
    days = (expires - dt.datetime.now(dt.timezone.utc)).days
    r.ssl_days_left = days
    issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "?")
    if days < 0:
        r.add("critical", "ssl", f"Certificate EXPIRED {-days} days ago.")
    elif days <= 7:
        r.add("high", "ssl", f"Certificate expires in {days} days ({expires:%Y-%m-%d}, issuer {issuer}).")
    elif days <= cfg["ssl_warn_days"]:
        r.add("medium", "ssl", f"Certificate expires in {days} days ({expires:%Y-%m-%d}, issuer {issuer}).")
    if r.tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        r.add("high", "ssl", f"Old TLS version negotiated: {r.tls_version}.")


def check_http_redirect(host: str, r: SiteResult, cfg: dict) -> None:
    try:
        _, _, _, _, final = http_get(f"http://{host}/", cfg, max_bytes=1)
        if not final.startswith("https://"):
            r.add("medium", "https", "Plain HTTP does not redirect to HTTPS.")
    except Exception:
        pass  # port 80 closed is fine


def check_headers_and_tech(headers: dict, html: str, r: SiteResult) -> _TextExtractor:
    for h, (sev, msg) in SECURITY_HEADERS.items():
        if h not in headers:
            r.add(sev, "headers", msg)

    parsed = page_text(html)
    tech = []
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        if headers.get(h):
            tech.append(headers[h])
    if parsed.generator:
        tech.append(parsed.generator)
    m = re.search(r"wp-(?:content|includes)/[^\"']*\?ver=(\d+\.\d+(?:\.\d+)?)", html)
    if "wp-content" in html and not any("wordpress" in t.lower() for t in tech):
        tech.append("WordPress" + (f" (asset ver {m.group(1)}, unconfirmed)" if m else ""))
    r.tech = tech

    if any(re.search(r"\d", t) for t in tech if t.lower().startswith(("server", "apache", "nginx", "php", "microsoft"))):
        r.add("low", "tech", "Server reveals exact software version in headers (helps attackers).")

    blob = " ".join(tech).lower()
    for product, rx, minimum in OUTDATED_RULES:
        mm = re.search(rx, blob)
        if mm:
            found = tuple(int(x) for x in mm.groups())
            if version_tuple_below(found, minimum):
                v = ".".join(map(str, found))
                need = ".".join(map(str, minimum))
                r.add("high", "outdated", f"{product} {v} looks outdated (want >= {need}). Check CVEs and patch.")
    return parsed


def check_defacement(url: str, parsed: _TextExtractor, html: str, r: SiteResult, db: sqlite3.Connection) -> None:
    text = "\n".join(parsed.parts)
    low = (text + " " + parsed.title).lower()
    hits = [w for w in DEFACE_WORDS if w in low]
    if hits:
        r.add("critical", "defacement", f"Defacement words on homepage: {', '.join(hits)}. Check NOW.")

    digest = hashlib.sha256(text.encode()).hexdigest()
    row = db.execute("SELECT text, hash FROM baseline WHERE url = ?", (url,)).fetchone()
    if row is None:
        db.execute("INSERT INTO baseline(url, text, hash, saved_at) VALUES (?,?,?,?)",
                   (url, text, digest, dt.datetime.now().isoformat(timespec="seconds")))
        r.add("info", "defacement", "First run: saved homepage as the 'good' baseline.")
        return
    if row[1] == digest:
        return
    ratio = difflib.SequenceMatcher(None, row[0], text).ratio()
    if ratio < 0.5:
        r.add("high", "defacement", f"Homepage changed a lot ({int((1-ratio)*100)}% different from baseline). "
              "Could be a redesign or defacement. Look, then run --reset-baseline if OK.")
    elif ratio < 0.85:
        r.add("info", "defacement", f"Homepage content changed {int((1-ratio)*100)}% since baseline (normal updates?).")


def check_email_dns(host: str, r: SiteResult) -> None:
    domain = host[4:] if host.startswith("www.") else host
    try:
        spf = [t for t in doh_txt(domain) if t.lower().startswith("v=spf1")]
        dmarc = [t for t in doh_txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    except Exception as e:
        r.add("info", "dns", f"Could not check DNS records: {e}")
        return
    if not spf:
        r.add("medium", "dns", f"No SPF record on {domain}: scammers can more easily fake email from it.")
    elif re.search(r"\+all\b", spf[0]):
        r.add("high", "dns", f"SPF on {domain} uses '+all' (allows anyone to send).")
    if not dmarc:
        r.add("medium", "dns", f"No DMARC record on {domain}: spoofed email is not blocked or reported.")
    else:
        m = re.search(r"\bp=(\w+)", dmarc[0], re.I)
        if m and m.group(1).lower() == "none":
            r.add("low", "dns", f"DMARC on {domain} is p=none (monitor only, does not block spoofing).")


def check_leaks(base: str, r: SiteResult, cfg: dict) -> None:
    for path, name, test in LEAK_PATHS:
        try:
            status, headers, body, _, _ = http_get(base.rstrip("/") + path, cfg, max_bytes=20_000)
        except Exception:
            continue
        if status == 200 and test(body):
            r.add("critical", "leak", f"{name}: {path} is publicly readable. Remove/block it now.")
        time.sleep(0.5)  # be gentle


def check_site(site: dict, cfg: dict, db: sqlite3.Connection) -> SiteResult:
    url = site["url"]
    host = urllib.parse.urlparse(url).hostname or url
    r = SiteResult(name=site.get("name", host), url=url, owner=site.get("owner", ""))

    try:
        status, headers, body, ms, _ = http_get(url, cfg)
        r.up, r.status, r.response_ms = status < 500, status, ms
        if status >= 400:
            r.add("high", "uptime", f"Homepage returned HTTP {status}.")
        if ms > 5000:
            r.add("low", "uptime", f"Slow response: {ms} ms.")
    except Exception as e:
        r.add("critical", "uptime", f"Site unreachable: {e.__class__.__name__}: {e}")
        check_email_dns(host, r)
        return r

    html = body.decode("utf-8", errors="replace")
    if url.startswith("https://"):
        check_ssl(host, r, cfg)
    else:
        r.add("high", "https", "Site URL is plain HTTP, not HTTPS.")
    check_http_redirect(host, r, cfg)
    parsed = check_headers_and_tech(headers, html, r)
    check_defacement(url, parsed, html, r, db)
    check_email_dns(host, r)
    if site.get("permission"):
        check_leaks(url, r, cfg)
    r.findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return r


# ------------------------------------------------------------------- storage
def open_db() -> sqlite3.Connection:
    db = sqlite3.connect(DB_PATH)
    db.execute("CREATE TABLE IF NOT EXISTS baseline(url TEXT PRIMARY KEY, text TEXT, hash TEXT, saved_at TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, run_at TEXT, results TEXT)")
    cols = {r[1] for r in db.execute("PRAGMA table_info(runs)")}
    if "kind" not in cols:  # migrate old DBs
        db.execute("ALTER TABLE runs ADD COLUMN kind TEXT DEFAULT 'full'")
    db.execute("CREATE TABLE IF NOT EXISTS alerts_sent(url TEXT, message TEXT, sent_at TEXT, "
               "check_name TEXT DEFAULT '', PRIMARY KEY(url, message))")
    if "check_name" not in {r[1] for r in db.execute("PRAGMA table_info(alerts_sent)")}:
        db.execute("ALTER TABLE alerts_sent ADD COLUMN check_name TEXT DEFAULT ''")
    return db


def previous_run(db: sqlite3.Connection, kind: str = "full") -> dict[str, dict]:
    row = db.execute("SELECT results FROM runs WHERE kind = ? ORDER BY id DESC LIMIT 1", (kind,)).fetchone()
    return {x["url"]: x for x in json.loads(row[0])} if row else {}


# -------------------------------------------------------------------- alerts
ALERT_LEVELS = ("critical", "high")
SEV_ICON = {"critical": "🚨", "high": "🔴", "medium": "🟡", "low": "🟢", "info": "⚪"}


def telegram_send(text: str) -> None:
    token, chat = os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
    if not token or not chat:
        raise RuntimeError("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set")
    # Telegram limit is 4096 chars per message: split on line breaks where possible.
    chunks, cur = [], ""
    for line in text.splitlines(keepends=True):
        while len(line) > 4000:
            if cur:
                chunks.append(cur)
                cur = ""
            chunks.append(line[:4000])
            line = line[4000:]
        if len(cur) + len(line) > 4000:
            chunks.append(cur)
            cur = ""
        cur += line
    if cur.strip():
        chunks.append(cur)
    for chunk in chunks:
        data = urllib.parse.urlencode({"chat_id": chat, "text": chunk,
                                       "disable_web_page_preview": "true"}).encode()
        urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data=data, timeout=20).read()
        time.sleep(1)  # stay under Telegram's rate limit for long reports


def send_alerts(results: list[SiteResult], db: sqlite3.Connection, resend_hours: int,
                skipped_checks: frozenset[str] = frozenset()) -> int:
    """Telegram-alert critical/high findings. Each one is sent once, then again
    only after `resend_hours` if still broken. Fixed items send a 'resolved' note.
    Alerts from checks in `skipped_checks` (not run this time) are never marked resolved."""
    now = dt.datetime.now()
    lines, resolved = [], []
    current = {(r.url, f.message) for r in results for f in r.findings if f.severity in ALERT_LEVELS}

    for r in results:
        for f in r.findings:
            if f.severity not in ALERT_LEVELS:
                continue
            row = db.execute("SELECT sent_at FROM alerts_sent WHERE url=? AND message=?", (r.url, f.message)).fetchone()
            if row and now - dt.datetime.fromisoformat(row[0]) < dt.timedelta(hours=resend_hours):
                continue
            lines.append(f"{SEV_ICON[f.severity]} {f.severity.upper()} — {r.name}\n{r.url}\n{f.message}")
            db.execute("INSERT OR REPLACE INTO alerts_sent(url, message, sent_at, check_name) VALUES (?,?,?,?)",
                       (r.url, f.message, now.isoformat(), f.check))

    checked = {r.url for r in results}
    for url, msg, chk in db.execute("SELECT url, message, check_name FROM alerts_sent").fetchall():
        if chk in skipped_checks:
            continue
        if url in checked and (url, msg) not in current:
            resolved.append(f"✅ RESOLVED — {url}\n{msg}")
            db.execute("DELETE FROM alerts_sent WHERE url=? AND message=?", (url, msg))

    if not lines and not resolved:
        db.commit()
        return 0
    text = "🛡 bt-watchdog alert\n\n" + "\n\n".join(lines + resolved)
    telegram_send(text)  # raise before commit so unsent alerts retry next run
    db.commit()
    return len(lines) + len(resolved)


# ----------------------------------------------------------------------- bot
BOT_HELP = ("🛡 bt-watchdog bot\n\n"
            "report — latest full report\n"
            "status — quick status of every site (latest check)\n"
            "check — run a fresh full check now (report in a few minutes)\n"
            "help — this message")


def telegram_api(method: str, params: dict) -> dict:
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    if not token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN not set")
    data = urllib.parse.urlencode(params).encode()
    with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/{method}", data=data, timeout=30) as r:
        return json.load(r)


def latest_report_text() -> str:
    reports = sorted(REPORT_DIR.glob("report_*.md")) if REPORT_DIR.exists() else []
    if not reports:
        return "No report yet. Send \"check\" to run one now."
    p = reports[-1]
    return f"📋 Latest report — {p.stem.removeprefix('report_')}\n\n" + p.read_text(encoding="utf-8")


def status_text(db: sqlite3.Connection) -> str:
    row = db.execute("SELECT run_at, kind, results FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return "No checks have run yet. Send \"check\" to run one now."
    run_at, kind, results = row
    lines = [f"📊 Status — last {kind} check {run_at.replace('T', ' ')} (GitHub time, UTC)", ""]
    for r in json.loads(results):
        fs = r["findings"]
        worst = min((f["severity"] for f in fs), key=SEVERITY_ORDER.get) if fs else "ok"
        icon = SEV_ICON.get(worst, "✅")
        state = f"UP, HTTP {r['status']}, {r['response_ms']} ms" if r["up"] else "DOWN"
        ssl_txt = f", SSL {r['ssl_days_left']} days" if r.get("ssl_days_left") is not None else ""
        lines.append(f"{icon} {r['name']} — {state}{ssl_txt}, worst: {worst.upper()}")
    return "\n".join(lines)


def bot_poll(db: sqlite3.Connection) -> bool:
    """Answer commands sent to the bot since the last poll. Only the chat in
    TELEGRAM_CHAT_ID is answered; anyone else is ignored. Returns True when a
    fresh check was requested."""
    chat = str(os.getenv("TELEGRAM_CHAT_ID", ""))
    if not chat:
        raise RuntimeError("TELEGRAM_CHAT_ID not set")
    updates = telegram_api("getUpdates", {"timeout": 0, "allowed_updates": '["message"]'}).get("result", [])
    if not updates:
        print("Bot: no new messages.")
        return False
    # Confirm them first, so a message that fails is not answered again every 5 minutes.
    telegram_api("getUpdates", {"offset": updates[-1]["update_id"] + 1, "timeout": 0})

    want_check = False
    for u in updates:
        msg = u.get("message") or {}
        if str(msg.get("chat", {}).get("id")) != chat:
            print("Bot: ignored a message from another chat.")
            continue
        words = (msg.get("text") or "").strip().split()
        cmd = words[0].lower().lstrip("/").split("@")[0] if words else ""
        if cmd == "report":
            telegram_send(latest_report_text())
        elif cmd == "status":
            telegram_send(status_text(db))
        elif cmd == "check":
            if not want_check:
                want_check = True
                telegram_send("🔎 Starting a fresh full check. The report will arrive in a few minutes.")
        else:
            telegram_send(BOT_HELP)
        print(f"Bot: answered \"{cmd or '(empty)'}\".")
    return want_check


# -------------------------------------------------------------------- report
def raw_report(results: list[SiteResult], prev: dict[str, dict]) -> str:
    today = dt.date.today().isoformat()
    lines = [f"# bt-watchdog raw results — {today}", ""]
    counts = {"ok": 0}
    for r in results:
        counts[r.worst] = counts.get(r.worst, 0) + 1
    lines.append("Summary: " + ", ".join(f"{k}: {v}" for k, v in counts.items()))
    lines.append("")
    for r in results:
        lines.append(f"## {r.name} ({r.url}) — worst: {r.worst.upper()}")
        lines.append(f"- Owner: {r.owner} | Up: {r.up} | HTTP {r.status} | {r.response_ms} ms | "
                     f"SSL days left: {r.ssl_days_left} | TLS: {r.tls_version}")
        if r.tech:
            lines.append(f"- Software seen: {'; '.join(r.tech)}")
        old = prev.get(r.url)
        if old:
            old_msgs = {f["message"] for f in old["findings"]}
            new_msgs = {f.message for f in r.findings}
            fixed = old_msgs - new_msgs
            if fixed:
                lines.append(f"- Fixed since last run: {len(fixed)}")
        for f in r.findings:
            new_tag = ""
            if old and f.message not in {x["message"] for x in old["findings"]}:
                new_tag = " [NEW]"
            lines.append(f"- [{f.severity.upper()}] ({f.check}) {f.message}{new_tag}")
        if not r.findings:
            lines.append("- No problems found.")
        lines.append("")
    return "\n".join(lines)


AI_PROMPT = """You are a security analyst writing a weekly website health report for a Bhutanese
organisation. Below are raw automated check results for several .bt websites.

Write the report in plain, simple English for a non-technical manager:
1. One-paragraph overview (how many sites OK, what is most urgent).
2. "Fix now" list: critical/high items, each with the site, the problem in plain words,
   and a concrete fix step for the web admin.
3. "Fix soon" list: medium items, short.
4. "Good news": things fixed since last run, sites with no problems.
Do not invent findings that are not in the data. Keep it under 500 words.
{dzongkha}
RAW RESULTS:
{raw}"""


def ai_summary(raw: str, dzongkha: bool) -> str:
    extra = "After the English report, add a short summary of the overview in Dzongkha.\n" if dzongkha else ""
    prompt = AI_PROMPT.format(raw=raw, dzongkha=extra)
    provider = os.getenv("LLM_PROVIDER", "anthropic").lower()

    if provider == "ollama":
        body = {"model": os.getenv("OLLAMA_MODEL", "llama3.1"), "stream": False,
                "messages": [{"role": "user", "content": prompt}]}
        host = os.getenv("OLLAMA_HOST", "http://localhost:11434")
        req = urllib.request.Request(f"{host}/api/chat", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.load(r)["message"]["content"]

    key = os.getenv("ANTHROPIC_API_KEY")
    if not key:
        raise RuntimeError("ANTHROPIC_API_KEY not set (or set LLM_PROVIDER=ollama)")
    body = {"model": os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5"), "max_tokens": 2000,
            "messages": [{"role": "user", "content": prompt}]}
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=json.dumps(body).encode(),
                                 headers={"x-api-key": key, "anthropic-version": "2023-06-01",
                                          "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = json.load(r)
    return "".join(b.get("text", "") for b in data["content"])


# ---------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description="Weekly security health check for .bt websites")
    ap.add_argument("--config", default=str(HERE / "sites.toml"))
    ap.add_argument("--no-ai", action="store_true", help="skip the LLM summary")
    ap.add_argument("--dzongkha", action="store_true", help="add a Dzongkha summary (AI)")
    ap.add_argument("--reset-baseline", metavar="URL", help="accept current homepage of URL as good")
    ap.add_argument("--telegram", action="store_true",
                    help="send CRITICAL/HIGH alerts and the full report to Telegram")
    ap.add_argument("--quick", action="store_true",
                    help="fast alert run (e.g. hourly): no AI, no report file, no leak checks; implies --telegram")
    ap.add_argument("--resend-hours", type=int, default=24, help="re-alert a still-broken item after N hours")
    ap.add_argument("--bot", action="store_true",
                    help="answer Telegram commands (report / status / check / help) and exit")
    args = ap.parse_args()

    if args.bot:
        want_check = bot_poll(open_db())
        out = os.getenv("GITHUB_OUTPUT")
        if out:  # tell the workflow whether to start a full check
            with open(out, "a") as f:
                f.write(f"check={'true' if want_check else 'false'}\n")
        return 0
    if args.quick:
        args.telegram, args.no_ai = True, True

    conf = tomllib.loads(Path(args.config).read_text())
    cfg = {"timeout_seconds": 15, "ssl_warn_days": 21, "user_agent": "bt-watchdog/0.1"}
    cfg.update(conf.get("settings", {}))
    db = open_db()

    if args.reset_baseline:
        db.execute("DELETE FROM baseline WHERE url = ?", (args.reset_baseline,))
        db.commit()
        print(f"Baseline cleared for {args.reset_baseline}; next run saves a new one.")
        return 0

    sites = conf.get("site", [])
    if not sites:
        print("No [[site]] entries in config.", file=sys.stderr)
        return 1

    kind = "quick" if args.quick else "full"
    prev = previous_run(db, "full")
    results = []
    for s in sites:
        print(f"Checking {s['url']} ...", flush=True)
        if args.quick:
            s = {**s, "permission": False}  # skip leak checks on frequent runs
        results.append(check_site(s, cfg, db))
    db.execute("INSERT INTO runs(run_at, results, kind) VALUES (?, ?, ?)",
               (dt.datetime.now().isoformat(timespec="seconds"),
                json.dumps([asdict(r) for r in results]), kind))
    db.commit()

    if args.telegram:
        try:
            skipped = frozenset({"leak"}) if args.quick else frozenset()
            n = send_alerts(results, db, args.resend_hours, skipped)
            print(f"Telegram: {n} alert(s) sent." if n else "Telegram: nothing new to alert.")
        except Exception as e:
            print(f"Telegram failed: {e}", file=sys.stderr)

    if args.quick:
        return 2 if any(r.worst == "critical" for r in results) else 0

    raw = raw_report(results, prev)
    report = raw
    if not args.no_ai:
        try:
            report = ai_summary(raw, args.dzongkha) + "\n\n---\n\n" + raw
        except Exception as e:
            print(f"AI summary skipped: {e}", file=sys.stderr)

    REPORT_DIR.mkdir(exist_ok=True)
    out = REPORT_DIR / f"report_{dt.date.today().isoformat()}.md"
    out.write_text(report, encoding="utf-8")
    print(f"\nReport saved: {out}")

    if args.telegram:
        worst = min((r.worst for r in results), key=lambda w: SEVERITY_ORDER.get(w, 9))
        header = f"📋 bt-watchdog weekly report — {dt.date.today()}\nWorst: {worst.upper()} ({len(results)} sites)\n\n"
        try:
            telegram_send(header + report)
            print("Telegram: report sent.")
        except Exception as e:
            print(f"Telegram report failed: {e}", file=sys.stderr)

    critical = any(r.worst == "critical" for r in results)
    return 2 if critical else 0


if __name__ == "__main__":
    sys.exit(main())

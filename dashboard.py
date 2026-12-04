#!/usr/bin/env python3
"""
bt-watchdog dashboard over watchdog.db. Standard library only.

Live server:
    python3 dashboard.py                          # http://127.0.0.1:8080
    DASH_USER=admin DASH_PASS=secret python3 dashboard.py --host 0.0.0.0

Static export (for GitHub Pages or any static host):
    python3 dashboard.py --export site/           # FULL details: keep private!
    python3 dashboard.py --export site/ --public  # safe status page only

--public shows only up/down, speed and SSL days left. No findings, no software
versions, no reports, so it gives attackers nothing useful.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import json
import os
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("WATCHDOG_DATA", HERE))
DB_PATH = DATA_DIR / "watchdog.db"
REPORT_DIR = DATA_DIR / "reports"

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "ok": 5}
COLOR = {"critical": "#c62828", "high": "#ef6c00", "medium": "#f9a825",
         "low": "#1e88e5", "info": "#90a4ae", "ok": "#2e7d32", "down": "#c62828", "up": "#2e7d32"}

CSS = """
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:0;background:#f5f6f8;color:#1c1f24}
header{background:#1c2a3a;color:#fff;padding:14px 24px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px}
header h1{font-size:18px;margin:0}header span{opacity:.75;font-size:13px}
main{max-width:1100px;margin:0 auto;padding:20px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-bottom:20px}
.tile{background:#fff;border-radius:10px;padding:14px;border-left:6px solid #ccc}
.tile b{display:block;font-size:26px}.tile small{color:#555;text-transform:uppercase;font-size:11px;letter-spacing:.05em}
.wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid #eee;font-size:14px;vertical-align:top}
th{background:#fafafa;font-size:12px;text-transform:uppercase;color:#666}
.pill{display:inline-block;padding:2px 9px;border-radius:99px;color:#fff;font-size:12px;font-weight:600}
.hist{display:flex;gap:2px}.hist i{width:9px;height:18px;border-radius:2px;display:block}
a{color:#1565c0;text-decoration:none}a:hover{text-decoration:underline}
.card{background:#fff;border-radius:10px;padding:16px;margin-bottom:16px}
ul.f{list-style:none;padding:0;margin:0}ul.f li{padding:8px 0;border-bottom:1px solid #f0f0f0}
.muted{color:#777;font-size:13px}pre{white-space:pre-wrap;background:#fff;padding:16px;border-radius:10px;font-size:13px}
h2{font-size:16px;margin:24px 0 10px}footer{text-align:center;color:#999;font-size:12px;padding:20px}
"""


# ------------------------------------------------------------------ linking
class Links:
    """Live server uses query URLs; static export uses relative .html files."""

    def __init__(self, static: bool, depth: int = 0):
        self.static, self.up = static, "../" * depth

    def home(self) -> str:
        return f"{self.up}index.html" if self.static else "/"

    def site(self, url: str) -> str:
        if self.static:
            return f"{self.up}sites/{slug(url)}.html"
        return "/site?url=" + urllib.parse.quote(url, safe="")

    def report(self, name: str) -> str:
        if self.static:
            return f"{self.up}reports/{Path(name).stem}.html"
        return "/report?f=" + urllib.parse.quote(name)


def slug(url: str) -> str:
    host = urllib.parse.urlparse(url).hostname or "site"
    return f"{host.replace('.', '-')}-{hashlib.sha1(url.encode()).hexdigest()[:6]}"


# ------------------------------------------------------------------ helpers
def pill(sev: str) -> str:
    return f'<span class="pill" style="background:{COLOR.get(sev, "#999")}">{html.escape(sev.upper())}</span>'


def worst(findings: list[dict]) -> str:
    return min((f["severity"] for f in findings), key=ORDER.get, default="ok")


def load_runs(limit: int = 30) -> list[tuple[str, str, list[dict]]]:
    if not DB_PATH.exists():
        return []
    db = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    try:
        cols = {r[1] for r in db.execute("PRAGMA table_info(runs)")}
        q = ("SELECT run_at, kind, results FROM runs ORDER BY id DESC LIMIT ?" if "kind" in cols
             else "SELECT run_at, 'full', results FROM runs ORDER BY id DESC LIMIT ?")
        return [(a, k, json.loads(r)) for a, k, r in db.execute(q, (limit,))]
    finally:
        db.close()


def page(title: str, body: str, subtitle: str = "", public: bool = False) -> bytes:
    robots = '<meta name="robots" content="noindex,nofollow">'
    foot = "Public status page" if public else "Internal — do not share"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{robots}
<title>{html.escape(title)}</title><style>{CSS}</style></head><body>
<header><h1>🛡 bt-watchdog</h1><span>{html.escape(subtitle)}</span></header>
<main>{body}</main><footer>{foot}</footer></body></html>""".encode()


# -------------------------------------------------------------------- views
def view_home(links: Links, public: bool = False) -> bytes:
    runs = load_runs()
    if not runs:
        return page("bt-watchdog", '<div class="card">No runs yet. Run <code>python3 watchdog.py</code> first.</div>',
                    public=public)
    run_at, kind, latest = runs[0]

    history: dict[str, list[str]] = {}
    for _, _, res in reversed(runs):
        for s in res:
            h = ("up" if s.get("up") else "down") if public else worst(s["findings"])
            history.setdefault(s["url"], []).append(h)

    if public:
        n_up = sum(1 for s in latest if s.get("up"))
        tiles = (f'<div class="tile" style="border-color:{COLOR["up"]}"><b>{n_up}</b><small>up</small></div>'
                 f'<div class="tile" style="border-color:{COLOR["down"]}"><b>{len(latest) - n_up}</b><small>down</small></div>')
        rows = []
        for s in sorted(latest, key=lambda s: (bool(s.get("up")), s["name"])):
            ssl_d = s.get("ssl_days_left")
            hist = "".join(f'<i title="{h}" style="background:{COLOR[h]}"></i>' for h in history[s["url"]][-30:])
            rows.append(f'<tr><td><b>{html.escape(s["name"])}</b><div class="muted">{html.escape(s["url"])}</div></td>'
                        f'<td>{"🟢 up" if s.get("up") else "🔴 down"}</td><td>{s.get("response_ms") or "—"} ms</td>'
                        f'<td>{"—" if ssl_d is None else f"{ssl_d} d"}</td><td><div class="hist">{hist}</div></td></tr>')
        body = (f'<div class="tiles">{tiles}</div><div class="wrap"><table><tr><th>Site</th><th>Status</th>'
                f'<th>Speed</th><th>SSL left</th><th>Uptime history</th></tr>{"".join(rows)}</table></div>')
        return page("Status", body, f"Last check: {run_at}", public=True)

    counts: dict[str, int] = {}
    for s in latest:
        counts[worst(s["findings"])] = counts.get(worst(s["findings"]), 0) + 1
    tiles = "".join(f'<div class="tile" style="border-color:{COLOR[k]}"><b>{counts.get(k, 0)}</b><small>{k}</small></div>'
                    for k in ("critical", "high", "medium", "low", "ok"))
    rows = []
    for s in sorted(latest, key=lambda s: ORDER[worst(s["findings"])]):
        ssl_d = s.get("ssl_days_left")
        hist = "".join(f'<i title="{h}" style="background:{COLOR[h]}"></i>' for h in history[s["url"]][-20:])
        n = sum(1 for f in s["findings"] if ORDER[f["severity"]] <= 2)
        rows.append(
            f'<tr><td><a href="{links.site(s["url"])}"><b>{html.escape(s["name"])}</b></a>'
            f'<div class="muted">{html.escape(s["url"])}</div></td><td>{pill(worst(s["findings"]))}</td>'
            f'<td>{"🟢 up" if s.get("up") else "🔴 down"}</td><td>{s.get("response_ms") or "—"} ms</td>'
            f'<td>{"—" if ssl_d is None else f"{ssl_d} d"}</td><td>{n}</td><td><div class="hist">{hist}</div></td></tr>')
    reports = sorted(REPORT_DIR.glob("report_*.md"), reverse=True)[:10] if REPORT_DIR.exists() else []
    rep = "".join(f'<li><a href="{links.report(p.name)}">{html.escape(p.name)}</a></li>' for p in reports) \
        or "<li class='muted'>No reports yet.</li>"
    body = f"""<div class="tiles">{tiles}</div><div class="wrap">
<table><tr><th>Site</th><th>Worst</th><th>Status</th><th>Speed</th><th>SSL left</th>
<th>Med+ issues</th><th>History (old → new)</th></tr>{''.join(rows)}</table></div>
<h2>Weekly reports</h2><div class="card"><ul class="f">{rep}</ul></div>"""
    return page("bt-watchdog", body, f"Last check: {run_at} ({kind}) · {len(latest)} sites")


def view_site(url: str, links: Links) -> bytes:
    runs = load_runs(1)
    site = next((s for s in (runs[0][2] if runs else []) if s["url"] == url), None)
    if not site:
        return page("Not found", f'<div class="card">Site not in latest run. <a href="{links.home()}">Back</a></div>')
    items = "".join(f'<li>{pill(f["severity"])} <span class="muted">{html.escape(f["check"])}</span><br>'
                    f'{html.escape(f["message"])}</li>' for f in site["findings"]) or "<li>No problems found. 🎉</li>"
    tech = html.escape("; ".join(site.get("tech") or [])) or "—"
    body = f"""<p><a href="{links.home()}">← All sites</a></p>
<div class="card"><h2 style="margin-top:0">{html.escape(site["name"])} {pill(worst(site["findings"]))}</h2>
<div class="muted">{html.escape(site["url"])} · owner: {html.escape(site.get("owner") or "—")}</div>
<p>HTTP {site.get("status")} · {site.get("response_ms")} ms · SSL {site.get("ssl_days_left")} days ·
TLS {html.escape(str(site.get("tls_version")))}<br>Software: {tech}</p></div>
<div class="card"><ul class="f">{items}</ul></div>"""
    return page(site["name"], body, runs[0][0])


def view_report(name: str, links: Links) -> bytes | None:
    p = (REPORT_DIR / name).resolve()
    if p.parent != REPORT_DIR.resolve() or not p.name.startswith("report_") or not p.exists():
        return None
    return page(name, f'<p><a href="{links.home()}">← Back</a></p><pre>{html.escape(p.read_text(encoding="utf-8"))}</pre>',
                name)


# ------------------------------------------------------------------- export
def export_static(out: Path, public: bool) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / ".nojekyll").write_text("")
    (out / "robots.txt").write_text("User-agent: *\nDisallow: /\n")
    (out / "index.html").write_bytes(view_home(Links(True), public))
    n = 1
    if not public:
        runs = load_runs(1)
        (out / "sites").mkdir(exist_ok=True)
        for s in (runs[0][2] if runs else []):
            (out / "sites" / f"{slug(s['url'])}.html").write_bytes(view_site(s["url"], Links(True, 1)))
            n += 1
        if REPORT_DIR.exists():
            (out / "reports").mkdir(exist_ok=True)
            for p in REPORT_DIR.glob("report_*.md"):
                (out / "reports" / f"{p.stem}.html").write_bytes(view_report(p.name, Links(True, 1)))
                n += 1
    print(f"Exported {n} page(s) to {out} ({'PUBLIC status only' if public else 'FULL details — keep private'})")


# ------------------------------------------------------------------- server
class Handler(BaseHTTPRequestHandler):
    def _auth_ok(self) -> bool:
        user, pw = os.getenv("DASH_USER"), os.getenv("DASH_PASS")
        if not user:
            return True
        want = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
        return hmac.compare_digest(self.headers.get("Authorization", ""), want)

    def _send(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._auth_ok():
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="bt-watchdog"')
            self.end_headers()
            return
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        links = Links(False)
        try:
            if u.path == "/":
                return self._send(200, view_home(links))
            if u.path == "/site":
                return self._send(200, view_site(q.get("url", [""])[0], links))
            if u.path == "/report":
                body = view_report(q.get("f", [""])[0], links)
                return self._send(200, body) if body else self._send(404, page("404", "Not found"))
            self._send(404, page("404", "Not found"))
        except Exception as e:
            self._send(500, page("Error", f"<pre>{html.escape(str(e))}</pre>"))

    def log_message(self, fmt, *args):
        pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--export", metavar="DIR", help="write a static site to DIR instead of serving")
    ap.add_argument("--public", action="store_true", help="with --export: safe status page only (no findings)")
    a = ap.parse_args()
    if a.export:
        export_static(Path(a.export), a.public)
        return
    if a.host != "127.0.0.1" and not os.getenv("DASH_USER"):
        print("WARNING: dashboard exposed without DASH_USER/DASH_PASS.")
    print(f"Dashboard: http://{a.host}:{a.port}")
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()

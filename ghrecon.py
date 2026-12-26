#!/usr/bin/env python3
"""
GH-Recon v7 - Full GitHub Recon + Self Web Audit + Down (Stress Test)
HANYA UNTUK LOCALHOST / DOMAIN MILIK SENDIRI.
"""

import argparse
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

try:
    from db import LootDB
except ImportError:
    LootDB = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
console = Console()
API = "https://api.github.com"

# ===================== SECRET PATTERNS =====================
SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "AWS Secret": r"aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z-]{10,}",
    "Google API": r"AIza[0-9A-Za-z\-_]{35}",
    "Private Key": r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----",
    "JWT": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "Stripe Key": r"sk_live_[0-9a-zA-Z]{24,}",
    "Generic API Key": r"(?i)(api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"][A-Za-z0-9]{20,}['\"]",
    "Password": r"(?i)(password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"]{8,}['\"]",
    "DB URL": r"(?i)(mysql|postgres|mongodb)://[^\s'\"<>]+",
}

# ===================== TARGET PARSER =====================
def expand_short_url(url):
    try:
        r = requests.head(url, allow_redirects=True, timeout=10)
        return r.url
    except Exception:
        return url


def parse_target(value):
    value = value.strip()
    if value.startswith(("https://git.io/", "http://git.io/")):
        value = expand_short_url(value)
    value = value.rstrip("/")

    m = re.match(r"(?:https?://)?([^.]+)\.github\.io(?:/|$)", value)
    if m:
        return m.group(1), None

    m = re.match(r"git@github\.com:([^/]+)/(.+?)(?:\.git)?$", value)
    if m:
        return m.group(1), m.group(2).removesuffix(".git")

    m = re.match(r"(?:https?://)?gist\.github\.com/([^/]+)", value)
    if m:
        return m.group(1), None

    value = re.sub(r"^https?://", "", value)
    value = re.sub(r"^www\.", "", value)
    value = re.sub(r"^github\.com/", "", value)
    value = value.split("?")[0].split("#")[0]

    parts = [p for p in value.split("/") if p]
    if not parts:
        return value, None

    if len(parts) >= 2 and parts[0] in ("orgs", "users"):
        return parts[1], None

    owner = parts[0]
    repo = parts[1].removesuffix(".git") if len(parts) >= 2 else None
    return owner, repo


# ===================== API HELPERS =====================
def headers(token=None):
    h = {"Accept": "application/vnd.github+json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def fetch(url, token=None):
    try:
        r = requests.get(url, headers=headers(token), timeout=20)
        if r.status_code in (403, 404):
            return None
        r.raise_for_status()
        return r.json()
    except requests.RequestException:
        return None


def get_user_repos(user, token, limit=100):
    repos, page = [], 1
    while len(repos) < limit:
        batch = fetch(f"{API}/users/{user}/repos?per_page=100&page={page}", token)
        if not batch:
            break
        repos.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return repos[:limit]


def init_db(args):
    if not LootDB:
        return None
    return LootDB(getattr(args, "db", None))


def scan_repo_for_secrets(owner, name, branch, token, max_files=100):
    findings = []
    tree = fetch(f"{API}/repos/{owner}/{name}/git/trees/{branch}?recursive=1", token)
    if not tree or "tree" not in tree:
        return findings

    suspicious = [
        f for f in tree["tree"]
        if f["type"] == "blob"
        and f["path"].endswith((
            ".env", ".txt", ".json", ".yml", ".yaml",
            ".py", ".js", ".ts", ".php", ".java", ".go",
            ".rb", ".sh", ".xml", ".ini", ".cfg", ".conf", ".md"
        ))
        and f.get("size", 0) < 200_000
    ]

    for f in suspicious[:max_files]:
        try:
            rr = requests.get(
                f"https://raw.githubusercontent.com/{owner}/{name}/{branch}/{f['path']}",
                timeout=10,
            )
            content = rr.text if rr.status_code == 200 else ""
        except Exception:
            continue

        for label, pattern in SECRET_PATTERNS.items():
            for m in re.finditer(pattern, content):
                findings.append({
                    "repo": name,
                    "file": f["path"],
                    "type": label,
                    "match": m.group(0)[:80],
                    "url": f"https://github.com/{owner}/{name}/blob/{branch}/{f['path']}",
                })
                break
    return findings


# ===================== WEB GUARD =====================
WEB_UA = "GHRecon-SelfAudit/1.0"


def is_private_or_local(host):
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return True
    if host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def web_req(url, **kw):
    kw.setdefault("timeout", 12)
    kw.setdefault("verify", False)
    kw.setdefault("allow_redirects", True)
    kw.setdefault("headers", {"User-Agent": WEB_UA})
    return requests.get(url, **kw)


def web_guard(url, allow_remote=False):
    host = urlparse(url).hostname or ""
    if is_private_or_local(host):
        return
    if not allow_remote:
        console.print(
            "[red]Target publik terdeteksi.\n"
            "Kalau website/domain itu milikmu sendiri, tambahkan --i-own-this.[/red]"
        )
        sys.exit(1)
    console.print(f"[yellow]Remote target: {host} (konfirmasi pemilik sendiri)[/yellow]")


# ===================== SELF WEB AUDIT =====================
def web_check_headers(base):
    console.rule("[bold cyan]Security Headers[/bold cyan]")
    try:
        r = web_req(base)
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        return

    h = {k.lower(): v for k, v in r.headers.items()}
    expected = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "X-Frame-Options",
        "referrer-policy": "Referrer-Policy",
        "permissions-policy": "Permissions-Policy",
    }
    t = Table(box=box.ROUNDED)
    t.add_column("Header", style="cyan")
    t.add_column("Status")
    t.add_column("Value", style="dim")
    score = 0
    for k, label in expected.items():
        if k in h:
            score += 1
            t.add_row(label, "[green]ADA[/green]", h[k][:60])
        else:
            t.add_row(label, "[red]MISSING[/red]", "-")
    console.print(t)
    console.print(Panel.fit(
        f"Score: {score}/{len(expected)}\n"
        f"Server: {h.get('server', '-')}\n"
        f"X-Powered-By: {h.get('x-powered-by', '-')}\n"
        f"Status: {r.status_code}",
        title="Summary",
    ))


def web_check_tls(base):
    console.rule("[bold cyan]TLS[/bold cyan]")
    u = urlparse(base)
    if u.scheme != "https":
        console.print("[yellow]Bukan HTTPS, skip.[/yellow]")
        return
    host, port = u.hostname, u.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                console.print(Panel.fit(
                    f"Protocol: {ss.version()}\n"
                    f"Cipher: {ss.cipher()[0] if ss.cipher() else '-'}\n"
                    f"Issuer: {dict(x[0] for x in cert.get('issuer', []))}\n"
                    f"Valid until: {cert.get('notAfter', '-')}",
                    title="TLS Info",
                ))
    except Exception as e:
        console.print(f"[red]TLS error: {e}[/red]")


def web_check_exposed(base):
    console.rule("[bold red]Exposed Files[/bold red]")
    paths = [
        "/.git/HEAD", "/.env", "/config.php", "/wp-config.php",
        "/robots.txt", "/sitemap.xml", "/backup.zip", "/db.sql",
        "/phpinfo.php", "/.htaccess",
    ]
    t = Table(box=box.ROUNDED)
    t.add_column("Path", style="cyan")
    t.add_column("Status")
    t.add_column("Size", style="dim")

    for p in paths:
        try:
            r = web_req(urljoin(base, p))
            if r.status_code == 200:
                t.add_row(p, "[red]200 OPEN[/red]", str(len(r.content)))
            elif r.status_code in (301, 302):
                t.add_row(p, f"[yellow]{r.status_code}[/yellow]",
                          r.headers.get("Location", "-")[:40])
            else:
                t.add_row(p, f"[dim]{r.status_code}[/dim]", "-")
        except Exception as e:
            t.add_row(p, "[red]ERR[/red]", str(e)[:30])
    console.print(t)


def web_check_methods(base):
    console.rule("[bold cyan]HTTP Methods (OPTIONS)[/bold cyan]")
    try:
        r = requests.options(base, timeout=10, verify=False,
                             headers={"User-Agent": WEB_UA})
        allow = r.headers.get("Allow", r.headers.get("allow", "-"))
        console.print(Panel.fit(
            f"Status: {r.status_code}\nAllow: {allow}",
            title="OPTIONS",
        ))
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


def web_check_forms(base):
    console.rule("[bold cyan]Forms & Inputs[/bold cyan]")
    try:
        r = web_req(base)
        html = r.text
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        return

    forms = re.findall(r"<form[^>]*>", html, re.I)
    inputs = re.findall(r"<input[^>]*>", html, re.I)
    console.print(f"Forms: {len(forms)} | Inputs: {len(inputs)}")
    if forms:
        t = Table(box=box.ROUNDED)
        t.add_column("Form tag", style="dim")
        for f in forms[:20]:
            t.add_row(f[:100])
        console.print(t)


def cmd_attack(args):
    url = args.url
    web_guard(url, allow_remote=args.i_own_this)
    console.rule(f"[bold red]Self Web Audit: {url}[/bold red]")

    web_check_headers(url)
    web_check_tls(url)
    web_check_exposed(url)
    web_check_methods(url)
    web_check_forms(url)

    console.print(Panel.fit(
        "Audit selesai. Hanya untuk website sendiri / lab.",
        title="Done",
    ))


# ===================== DOWN / STRESS TEST =====================
def cmd_down(args):
    url = args.url
    web_guard(url, allow_remote=args.i_own_this)

    threads = args.threads
    duration = args.duration
    method = args.method.upper()

    console.rule(f"[bold red]STRESS TEST (DOWN): {url}[/bold red]")
    console.print(
        f"Threads: [bold]{threads}[/bold] | Duration: [bold]{duration}s[/bold] | "
        f"Method: [bold]{method}[/bold]\n"
        "[dim]Mulai dalam 3 detik... (Ctrl+C untuk stop)[/dim]"
    )
    time.sleep(3)

    stop_event = threading.Event()
    stats = {"ok": 0, "err": 0, "timeout": 0}
    lock = threading.Lock()

    def worker():
        sess = requests.Session()
        while not stop_event.is_set():
            try:
                if method == "GET":
                    r = sess.get(url, timeout=5, verify=False)
                elif method == "POST":
                    r = sess.post(url, data={"x": "A" * 1024}, timeout=5, verify=False)
                elif method == "HEAD":
                    r = sess.head(url, timeout=5, verify=False)
                else:
                    r = sess.get(url, timeout=5, verify=False)
                with lock:
                    stats["ok"] += 1
            except requests.Timeout:
                with lock:
                    stats["timeout"] += 1
            except Exception:
                with lock:
                    stats["err"] += 1

    threads_list = []
    for _ in range(threads):
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        threads_list.append(t)

    start = time.time()
    try:
        while time.time() - start < duration:
            elapsed = int(time.time() - start)
            with lock:
                console.print(
                    f"[dim][{elapsed}s] ok={stats['ok']} err={stats['err']} timeout={stats['timeout']}[/dim]",
                    end="\r",
                )
            time.sleep(1)
    except KeyboardInterrupt:
        console.print("\n[yellow]Dihentikan manual.[/yellow]")

    stop_event.set()
    for t in threads_list:
        t.join(timeout=2)

    console.print("\n")
    console.print(Panel.fit(
        f"Request sukses: [green]{stats['ok']}[/green]\n"
        f"Error: [red]{stats['err']}[/red]\n"
        f"Timeout: [yellow]{stats['timeout']}[/yellow]\n"
        f"Total: [bold]{stats['ok'] + stats['err'] + stats['timeout']}[/bold]",
        title="Stress Test Result",
    ))


# ===================== GITHUB COMMANDS =====================
def cmd_enum(args):
    owner, repo = parse_target(args.username)
    db = init_db(args)

    if repo:
        console.rule(f"[bold cyan]Enumerating repo {owner}/{repo}[/bold cyan]")
        r = fetch(f"{API}/repos/{owner}/{repo}", args.token)
        if not r:
            console.print("[red]Repo tidak ditemukan[/red]")
            return
        u = fetch(f"{API}/users/{r['owner']['login']}", args.token)
        if u and db:
            db.upsert_target(u)
        console.print(Panel.fit(
            f"[bold]{r['full_name']}[/bold]\n"
            f"Desc: {r.get('description') or '-'}\n"
            f"Stars: {r['stargazers_count']} | Forks: {r['forks_count']}\n"
            f"Language: {r.get('language') or '-'}\n"
            f"Updated: {r['updated_at'][:10]}",
            title="Repo Info",
        ))
        if db:
            db.log_scan(f"{owner}/{repo}", "enum-repo", 1)
            db.close()
        return

    console.rule(f"[bold cyan]Enumerating @{owner}[/bold cyan]")
    u = fetch(f"{API}/users/{owner}", args.token)
    if not u:
        console.print("[red]User tidak ditemukan[/red]")
        return

    tid = db.upsert_target(u) if db else 0
    repos = get_user_repos(owner, args.token)
    if db:
        db.save_repos(tid, repos)
        db.log_scan(owner, "enum", len(repos))

    console.print(Panel.fit(
        f"[bold]{u['name'] or u['login']}[/bold] (@{u['login']})\n"
        f"Bio: {u.get('bio') or '-'}\n"
        f"Email: {u.get('email') or '-'}\n"
        f"Company: {u.get('company') or '-'}\n"
        f"Location: {u.get('location') or '-'}\n"
        f"Blog: {u.get('blog') or '-'}\n"
        f"Followers: {u['followers']} | Repos: {u['public_repos']}",
        title="Profile",
    ))

    t = Table(title=f"Repos ({len(repos)})", box=box.ROUNDED)
    for col in ("Nama", "Language", "Stars", "Fork?", "Updated"):
        t.add_column(col)
    for r in repos[:30]:
        t.add_row(
            r["name"], r.get("language") or "-",
            str(r["stargazers_count"]),
            "yes" if r["fork"] else "no",
            r["updated_at"][:10],
        )
    console.print(t)
    if db:
        console.print(f"[green]Saved ke loot.db (target_id={tid})[/green]")
        db.close()


def cmd_secret_scan(args):
    owner, repo = parse_target(args.username)
    db = init_db(args)
    console.rule(f"[bold red]Secret Scan: {args.username}[/bold red]")

    if repo:
        r = fetch(f"{API}/repos/{owner}/{repo}", args.token)
        if not r:
            console.print("[red]Repo tidak ditemukan[/red]")
            return
        u = fetch(f"{API}/users/{r['owner']['login']}", args.token)
        tid = db.upsert_target(u) if (u and db) else None
        console.print(f"[dim]Scanning {owner}/{repo}...[/dim]")
        findings = scan_repo_for_secrets(owner, repo, r["default_branch"], args.token)
        target_label = f"{owner}/{repo}"
    else:
        u = fetch(f"{API}/users/{owner}", args.token)
        tid = db.upsert_target(u) if (u and db) else None
        if not tid:
            console.print("[red]Scan enum dulu atau user tidak ada.[/red]")
            return
        repos = get_user_repos(owner, args.token, limit=50)
        db.save_repos(tid, repos)
        console.print(f"[dim]Scanning {len(repos)} repos...[/dim]")
        findings = []
        for r in repos:
            if r["fork"] and not args.include_forks:
                continue
            console.print(f"  [dim]-> {r['name']}[/dim]", end="\r")
            findings.extend(scan_repo_for_secrets(
                r["owner"]["login"], r["name"], r["default_branch"], args.token
            ))
        target_label = owner

    if not findings:
        console.print("[green]Tidak ada secret terdeteksi.[/green]")
        if db:
            db.log_scan(target_label, "secrets", 0)
            db.close()
        return

    added = db.save_secrets(tid, findings) if (tid and db) else 0
    if db:
        db.log_scan(target_label, "secrets", added)

    t = Table(title=f"{len(findings)} Potensi Secret", box=box.ROUNDED)
    for col in ("Repo", "File", "Type", "Match"):
        t.add_column(col)
    for f in findings[:50]:
        t.add_row(f["repo"], f["file"], f["type"], f["match"])
    console.print(t)
    if db:
        console.print(f"[green]{added} baru disimpan ke loot.db[/green]")
        db.close()


def cmd_emails(args):
    owner, repo = parse_target(args.username)
    db = init_db(args)
    console.rule(f"[bold cyan]Email Leak: {args.username}[/bold cyan]")

    u = fetch(f"{API}/users/{owner}", args.token)
    tid = db.upsert_target(u) if (u and db) else None
    if not tid:
        console.print("[red]User tidak ditemukan.[/red]")
        return

    repos = ([fetch(f"{API}/repos/{owner}/{repo}", args.token)] if repo
             else get_user_repos(owner, args.token, limit=30))
    repos = [r for r in repos if r]

    emails, names = set(), set()
    for r in repos:
        commits = fetch(
            f"{API}/repos/{r['owner']['login']}/{r['name']}"
            f"/commits?author={owner}&per_page=100",
            args.token,
        )
        if not commits:
            continue
        for c in commits:
            if isinstance(c, dict) and "commit" in c:
                a = c["commit"]["author"]
                if a.get("email"):
                    emails.add(a["email"])
                if a.get("name"):
                    names.add(a["name"])

    if names:
        console.print(Panel.fit(
            "\n".join(f"  - {n}" for n in sorted(names)),
            title="Names",
        ))
    if emails:
        added = db.save_emails(tid, list(emails))
        db.log_scan(owner, "emails", added)
        console.print(Panel.fit(
            "\n".join(f"  - {e}" for e in sorted(emails)),
            title="Emails",
        ))
        console.print(f"[green]{added} baru disimpan[/green]")
    else:
        console.print("[yellow]Tidak ada email.[/yellow]")
    db.close()


def cmd_search(args):
    console.rule(f"[bold red]Search: '{args.query}'[/bold red]")
    data = fetch(
        f"{API}/search/code?q={requests.utils.quote(args.query)}"
        f"+in:file&per_page={args.limit}",
        args.token,
    )
    if not data:
        return
    t = Table(box=box.ROUNDED)
    for col in ("Repo", "File", "Link"):
        t.add_column(col)
    for item in data.get("items", []):
        t.add_row(
            item["repository"]["full_name"],
            item["name"],
            item["html_url"][:60],
        )
    console.print(t)
    console.print(f"[dim]Total: {data.get('total_count', 0)}[/dim]")


def cmd_org(args):
    org, _ = parse_target(args.org)
    console.rule(f"[bold cyan]Org: {org}[/bold cyan]")
    members = fetch(f"{API}/orgs/{org}/public_members?per_page=100", args.token) or []
    if members:
        console.print(f"[bold]Members ({len(members)}):[/bold]")
        for m in members[:50]:
            console.print(f"  - [cyan]{m['login']}[/cyan]")
    repos = fetch(f"{API}/orgs/{org}/repos?per_page=100&sort=updated", args.token) or []
    t = Table(title=f"Repos ({len(repos)})", box=box.ROUNDED)
    for col in ("Nama", "Language", "Stars"):
        t.add_column(col)
    for r in repos[:30]:
        t.add_row(r["name"], r.get("language") or "-", str(r["stargazers_count"]))
    console.print(t)


def cmd_dork(args):
    owner, _ = parse_target(args.username)
    console.rule(f"[bold yellow]Google Dorks: @{owner}[/bold yellow]")
    dorks = [
        f"site:github.com/{owner} password",
        f"site:github.com/{owner} api_key",
        f"site:github.com/{owner} token",
        f"site:github.com/{owner} .env",
        f"site:github.com/{owner} secret",
        f"site:github.com/{owner} credentials",
        f"site:github.com/{owner} aws",
    ]
    for d in dorks:
        url = f"https://www.google.com/search?q={requests.utils.quote(d)}"
        console.print(f"[cyan]{d}[/cyan]\n  [dim]{url}[/dim]\n")


def cmd_batch(args):
    path = Path(args.file)
    if not path.exists():
        console.print(f"[red]File tidak ada: {path}[/red]")
        return

    lines = [
        ln.strip() for ln in path.read_text().splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    console.print(f"[bold]Batch: {len(lines)} target[/bold]")

    db = init_db(args)
    summary = {"ok": 0, "fail": 0, "secrets": 0}

    for i, line in enumerate(lines, 1):
        owner, repo = parse_target(line)
        console.print(f"\n[bold cyan][{i}/{len(lines)}][/bold cyan] {owner}"
                      + (f"/{repo}" if repo else ""))
        try:
            u = fetch(f"{API}/users/{owner}", args.token)
            if not u:
                summary["fail"] += 1
                continue
            tid = db.upsert_target(u) if db else 0
            summary["ok"] += 1

            if args.command_type == "enum":
                repos = get_user_repos(owner, args.token, limit=args.limit)
                if db:
                    db.save_repos(tid, repos)
                    db.log_scan(owner, "batch-enum", len(repos))
                console.print(f"  -> {len(repos)} repos")

            elif args.command_type == "secrets":
                repos = ([fetch(f"{API}/repos/{owner}/{repo}", args.token)]
                         if repo else
                         get_user_repos(owner, args.token, limit=args.limit))
                repos = [r for r in repos if r]
                all_f = []
                for r in repos:
                    if r["fork"] and not args.include_forks:
                        continue
                    all_f.extend(scan_repo_for_secrets(
                        r["owner"]["login"], r["name"],
                        r["default_branch"], args.token
                    ))
                added = db.save_secrets(tid, all_f) if db else 0
                if db:
                    db.log_scan(owner, "batch-secrets", added)
                summary["secrets"] += added
                console.print(f"  -> {len(all_f)} findings ({added} baru)")
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            summary["fail"] += 1

    console.print(Panel.fit(
        f"OK: {summary['ok']}\nFail: {summary['fail']}\nSecrets baru: {summary['secrets']}",
        title="Batch Summary",
    ))
    if db:
        db.close()


def cmd_loot(args):
    db = init_db(args)
    if not db:
        console.print("[red]db.py tidak ditemukan[/red]")
        return

    raw = getattr(args, "target", None)
    target_filter = parse_target(raw)[0] if raw else None

    if args.action == "stats":
        s = db.stats()
        console.print(Panel.fit(
            "\n".join(f"[bold]{k:12}[/bold] {v}" for k, v in s.items()),
            title="Stats",
        ))

    elif args.action == "targets":
        rows = db.query(
            "SELECT username, name, followers, public_repos, scanned_at "
            "FROM targets ORDER BY scanned_at DESC"
        )
        t = Table(title="Targets", box=box.ROUNDED)
        for col in ("Username", "Name", "Followers", "Repos", "Scanned"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["name"] or "-",
                      str(r["followers"]), str(r["public_repos"]),
                      r["scanned_at"][:16])
        console.print(t)

    elif args.action == "secrets":
        sql = ("SELECT s.repo, s.file_path, s.secret_type, s.match_snippet, "
               "t.username FROM secrets s JOIN targets t ON t.id = s.target_id")
        params = ()
        if target_filter:
            sql += " WHERE LOWER(t.username) = LOWER(?)"
            params = (target_filter,)
        sql += " ORDER BY s.found_at DESC"
        rows = db.query(sql, params)
        t = Table(title=f"Secrets ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Repo", "File", "Type", "Match"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["repo"], r["file_path"],
                      r["secret_type"], r["match_snippet"])
        console.print(t)

    elif args.action == "emails":
        sql = ("SELECT t.username, e.email, e.source FROM emails e "
               "JOIN targets t ON t.id = e.target_id")
        params = ()
        if target_filter:
            sql += " WHERE LOWER(t.username) = LOWER(?)"
            params = (target_filter,)
        rows = db.query(sql, params)
        t = Table(title=f"Emails ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Email", "Source"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["email"], r["source"])
        console.print(t)

    elif args.action == "repos":
        sql = ("SELECT t.username, r.name, r.language, r.stars, r.forks "
               "FROM repos r JOIN targets t ON t.id = r.target_id")
        params = ()
        if target_filter:
            sql += " WHERE LOWER(t.username) = LOWER(?)"
            params = (target_filter,)
        sql += " ORDER BY r.stars DESC"
        rows = db.query(sql, params)
        t = Table(title=f"Repos ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Repo", "Language", "Stars", "Forks"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["name"], r["language"] or "-",
                      str(r["stars"]), str(r["forks"]))
        console.print(t)

    elif args.action == "export":
        data = {
            "exported_at": datetime.now().isoformat(),
            "targets": db.query("SELECT * FROM targets"),
            "repos": db.query("SELECT * FROM repos"),
            "secrets": db.query("SELECT * FROM secrets"),
            "emails": db.query("SELECT * FROM emails"),
        }
        out = args.output or "loot_export.json"
        Path(out).write_text(json.dumps(data, indent=2, default=str))
        console.print(f"[green]Exported ke {out}[/green]")

    elif args.action == "query":
        if not args.sql:
            console.print("[red]--sql wajib untuk action=query[/red]")
            return
        rows = db.query(args.sql)
        if not rows:
            console.print("[yellow]0 rows[/yellow]")
            return
        t = Table(box=box.ROUNDED)
        for col in rows[0].keys():
            t.add_column(col)
        for r in rows:
            t.add_row(*[str(v) for v in r.values()])
        console.print(t)

    elif args.action == "log":
        rows = db.query(
            "SELECT target, command, findings_count, scanned_at "
            "FROM scan_log ORDER BY scanned_at DESC LIMIT 50"
        )
        t = Table(title="Log", box=box.ROUNDED)
        for col in ("Target", "Command", "Findings", "When"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["target"], r["command"],
                      str(r["findings_count"]), r["scanned_at"][:16])
        console.print(t)

    elif args.action == "clear":
        for tbl in ("secrets", "emails", "repos", "targets", "scan_log"):
            db.conn.execute(f"DELETE FROM {tbl}")
        db.conn.commit()
        console.print("[green]DB dibersihkan.[/green]")

    db.close()


# ===================== MAIN =====================
def main():
    p = argparse.ArgumentParser(
        description="GH-Recon v7 - Full GitHub Recon + Self Web Audit + Down",
    )
    p.add_argument("--token", help="GitHub token")
    p.add_argument("--db", help="Path loot.db (default: loot.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("enum", help="Enumerasi user/repo")
    e.add_argument("username", help="Username, URL, atau owner/repo")
    e.set_defaults(func=cmd_enum)

    s = sub.add_parser("secrets", help="Scan secret")
    s.add_argument("username")
    s.add_argument("--include-forks", action="store_true")
    s.set_defaults(func=cmd_secret_scan)

    em = sub.add_parser("emails", help="Email leak")
    em.add_argument("username")
    em.set_defaults(func=cmd_emails)

    sl = sub.add_parser("search", help="Search code")
    sl.add_argument("query")
    sl.add_argument("--limit", type=int, default=20)
    sl.set_defaults(func=cmd_search)

    o = sub.add_parser("org", help="Enumerasi org")
    o.add_argument("org")
    o.set_defaults(func=cmd_org)

    d = sub.add_parser("dork", help="Google dorks")
    d.add_argument("username")
    d.set_defaults(func=cmd_dork)

    b = sub.add_parser("batch", help="Batch dari file")
    b.add_argument("file", help="File .txt (1 target per baris)")
    b.add_argument("command_type", choices=["enum", "secrets"])
    b.add_argument("--limit", type=int, default=30)
    b.add_argument("--include-forks", action="store_true")
    b.set_defaults(func=cmd_batch)

    lt = sub.add_parser("loot", help="Query loot DB")
    lt.add_argument("action", choices=[
        "stats", "targets", "repos", "secrets", "emails",
        "export", "query", "log", "clear"
    ])
    lt.add_argument("--target", help="Filter: username atau URL")
    lt.add_argument("--sql", help="Raw SQL")
    lt.add_argument("--output", help="Output file")
    lt.set_defaults(func=cmd_loot)

    at = sub.add_parser("attack", help="Audit website sendiri")
    at.add_argument("url", help="URL website sendiri")
    at.add_argument("--i-own-this", action="store_true",
                    help="Konfirmasi kamu pemilik domain/website remote")
    at.set_defaults(func=cmd_attack)

    dn = sub.add_parser("down", help="Stress test website sendiri (bikin down)")
    dn.add_argument("url", help="URL website sendiri, misal http://localhost:8000")
    dn.add_argument("--threads", type=int, default=200, help="Jumlah thread")
    dn.add_argument("--duration", type=int, default=30, help="Durasi (detik)")
    dn.add_argument("--method", choices=["GET", "POST", "HEAD"], default="GET")
    dn.add_argument("--i-own-this", action="store_true",
                    help="Konfirmasi pemilik domain remote")
    dn.set_defaults(func=cmd_down)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

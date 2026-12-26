cat > ~/GH-Recon/ghrecon.py <<'EOF'
#!/usr/bin/env python3
"""
GH-Recon v4 — GitHub Recon + Self Web Audit
Authorized security research only.
"""

import argparse
import json
import re
import socket
import ssl
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from db import LootDB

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
def expand_short_url(url: str) -> str:
    try:
        r = requests.head(url, allow_redirects=True, timeout=10)
        return r.url
    except Exception:
        return url


def parse_target(value: str) -> tuple[str, str | None]:
    value = value.strip()
    if value.startswith(("https://git.io/", "http://git.io/")):
        value = expand_short_url(value)
    value = value.rstrip("/")

    # GitHub Pages: https://user.github.io/...
    m = re.match(r"(?:https?://)?([^.]+)\.github\.io(?:/|$)", value)
    if m:
        return m.group(1), None

    # git@github.com:owner/repo.git
    m = re.match(r"git@github\.com:([^/]+)/(.+?)(?:\.git)?$", value)
    if m:
        return m.group(1), m.group(2).removesuffix(".git")

    # gist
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
        if r.status_code == 403:
            console.print("[yellow]⚠️ Rate limit. Pakai --token.[/yellow]")
            return None
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()
    except requests.RequestException as e:
        console.print(f"[red]Error: {e}[/red]")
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


# ===================== SELF WEB AUDIT (ATTACK) =====================
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "0.0.0.0")
WEB_UA = "GHRecon-SelfAudit/1.0"


def is_local_url(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host in LOCAL_HOSTS or host.endswith(".local")


def web_req(url, **kw):
    kw.setdefault("timeout", 12)
    kw.setdefault("verify", False)
    kw.setdefault("allow_redirects", True)
    kw.setdefault("headers", {"User-Agent": WEB_UA})
    return requests.get(url, **kw)


def web_guard(url: str, allow_remote: bool = False):
    if is_local_url(url):
        return
    if not allow_remote:
        console.print(
            "[red]❌ Hanya boleh ke localhost/.local.\n"
            "Kalau ini domain milikmu sendiri, tambahkan --i-own-this.[/red]"
        )
        sys.exit(1)
    console.print(f"[yellow]⚠️ Remote target: {urlparse(url).hostname} "
                  "(pastikan milikmu sendiri!)[/yellow]")


def web_check_headers(base: str):
    console.rule("[bold cyan]📋 Security Headers[/bold cyan]")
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
            t.add_row(label, "[green]✅ ada[/green]", h[k][:60])
        else:
            t.add_row(label, "[red]❌ MISSING[/red]", "-")
    console.print(t)
    console.print(Panel.fit(
        f"Score: [bold]{score}/{len(expected)}[/bold]\n"
        f"Server: {h.get('server', '-')}\n"
        f"X-Powered-By: {h.get('x-powered-by', '-')}\n"
        f"Status: {r.status_code}",
        title="Summary",
    ))


def web_check_tls(base: str):
    console.rule("[bold cyan]🔐 TLS[/bold cyan]")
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
                    f"Protocol: [green]{ss.version()}[/green]\n"
                    f"Cipher: {ss.cipher()[0] if ss.cipher() else '-'}\n"
                    f"Issuer: {dict(x[0] for x in cert.get('issuer', []))}\n"
                    f"Valid until: {cert.get('notAfter', '-')}",
                    title="TLS Info",
                ))
    except Exception as e:
        console.print(f"[red]TLS error: {e}[/red]")


def web_check_exposed(base: str):
    console.rule("[bold red]📂 Exposed Files[/bold red]")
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
        url = urljoin(base, p)
        try:
            r = web_req(url)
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


def web_check_methods(base: str):
    console.rule("[bold cyan]🛠️ HTTP Methods (OPTIONS)[/bold cyan]")
    try:
        r = requests.options(base, timeout=10, verify=False,
                             headers={"User-Agent": WEB_UA})
        allow = r.headers.get("Allow", r.headers.get("allow", "-"))
        console.print(Panel.fit(
            f"Status: {r.status_code}\nAllow: [bold]{allow}[/bold]",
            title="OPTIONS",
        ))
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


def web_check_cookies(base: str):
    console.rule("[bold cyan]🍪 Cookie Flags[/bold cyan]")
    try:
        r = web_req(base)
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        return

    cookies = r.cookies
    if not cookies:
        console.print("[yellow]Tidak ada cookie di response awal.[/yellow]")
        return

    t = Table(box=box.ROUNDED)
    for c in ("Name", "Secure", "HttpOnly", "SameSite", "Domain", "Path"):
        t.add_column(c)
    for c in cookies:
        # requests cookie object; flags hanya bisa dibaca dari raw header
        t.add_row(c.name, "-", "-", "-", c.domain or "-", c.path or "-")
    console.print(t)
    console.print("[dim]Catatan: cek raw Set-Cookie untuk flag lengkap.[/dim]")
    sc = r.headers.get("Set-Cookie", "")
    if sc:
        console.print(Panel.fit(sc[:300], title="Set-Cookie"))


def cmd_attack(args):
    url = args.url
    web_guard(url, allow_remote=args.i_own_this)
    console.rule(f"[bold red]🎯 Self Web Audit: {url}[/bold red]")

    web_check_headers(url)
    web_check_tls(url)
    web_check_exposed(url)
    web_check_methods(url)
    web_check_cookies(url)

    console.print(Panel.fit(
        "[green]Audit selesai.[/green]\n"
        "Ini pengecekan misconfig pasif/ringan untuk web sendiri,\n"
        "bukan exploit otomatis.",
        title="Done",
    ))


# ===================== GITHUB COMMANDS =====================
def cmd_enum(args):
    owner, repo = parse_target(args.username)
    db = init_db(args)

    if repo:
        console.rule(f"[bold cyan]🔎 Enumerating repo {owner}/{repo}[/bold cyan]")
        r = fetch(f"{API}/repos/{owner}/{repo}", args.token)
        if not r:
            console.print("[red]Repo tidak ditemukan[/red]")
            return
        u = fetch(f"{API}/users/{r['owner']['login']}", args.token)
        if u:
            db.upsert_target(u)
        console.print(Panel.fit(
            f"[bold]{r['full_name']}[/bold]\n"
            f"📝 {r.get('description') or '-'}\n"
            f"⭐ {r['stargazers_count']} | 🍴 {r['forks_count']} | "
            f"👁 {r['watchers_count']}\n"
            f"🌐 {r.get('homepage') or '-'}\n"
            f"📦 Language: {r.get('language') or '-'}\n"
            f"📅 Updated: {r['updated_at'][:10]}",
            title="📦 Repo",
        ))
        db.log_scan(f"{owner}/{repo}", "enum-repo", 1)
        return

    console.rule(f"[bold cyan]🔎 Enumerating @{owner}[/bold cyan]")
    u = fetch(f"{API}/users/{owner}", args.token)
    if not u:
        console.print("[red]User tidak ditemukan[/red]")
        return

    tid = db.upsert_target(u)
    repos = get_user_repos(owner, args.token)
    db.save_repos(tid, repos)
    db.log_scan(owner, "enum", len(repos))

    console.print(Panel.fit(
        f"[bold]{u['name'] or u['login']}[/bold] (@{u['login']})\n"
        f"Bio: {u.get('bio') or '-'}\n"
        f"Email: [yellow]{u.get('email') or '-'}[/yellow]\n"
        f"Company: {u.get('company') or '-'}\n"
        f"Location: {u.get('location') or '-'}\n"
        f"Blog: {u.get('blog') or '-'}\n"
        f"Followers: {u['followers']} | Repos: {u['public_repos']}",
        title="👤 Profile",
    ))

    t = Table(title=f"📦 Repos ({len(repos)})", box=box.ROUNDED)
    for col in ("Nama", "Language", "⭐", "Fork?", "Updated"):
        t.add_column(col)
    for r in repos[:30]:
        t.add_row(r["name"], r.get("language") or "-",
                  str(r["stargazers_count"]),
                  "yes" if r["fork"] else "no",
                  r["updated_at"][:10])
    console.print(t)
    console.print(f"[green]💾 Saved (target_id={tid}, {len(repos)} repos)[/green]")


def cmd_secret_scan(args):
    owner, repo = parse_target(args.username)
    db = init_db(args)
    console.rule(f"[bold red]🔐 Secret Scan: {args.username}[/bold red]")

    if repo:
        r = fetch(f"{API}/repos/{owner}/{repo}", args.token)
        if not r:
            console.print("[red]Repo tidak ditemukan[/red]")
            return
        u = fetch(f"{API}/users/{r['owner']['login']}", args.token)
        tid = db.upsert_target(u) if u else None
        console.print(f"[dim]Scanning {owner}/{repo}...[/dim]")
        findings = scan_repo_for_secrets(owner, repo, r["default_branch"], args.token)
        target_label = f"{owner}/{repo}"
    else:
        u = fetch(f"{API}/users/{owner}", args.token)
        tid = db.upsert_target(u) if u else db.get_target_id(owner)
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
            console.print(f"  [dim]→ {r['name']}[/dim]", end="\r")
            findings.extend(scan_repo_for_secrets(
                r["owner"]["login"], r["name"], r["default_branch"], args.token
            ))
        target_label = owner

    if not findings:
        console.print("[green]✅ Tidak ada secret terdeteksi.[/green]")
        db.log_scan(target_label, "secrets", 0)
        return

    added = db.save_secrets(tid, findings) if tid else 0
    db.log_scan(target_label, "secrets", added)

    t = Table(title=f"🚨 {len(findings)} Potensi Secret", box=box.ROUNDED)
    for col in ("Repo", "File", "Type", "Match"):
        t.add_column(col)
    for f in findings[:50]:
        t.add_row(f["repo"], f["file"], f["type"], f["match"])
    console.print(t)
    console.print(f"[green]💾 {added} baru disimpan ke loot.db[/green]")


def cmd_emails(args):
    owner, repo = parse_target(args.username)
    db = init_db(args)
    console.rule(f"[bold cyan]📧 Email Leak: {args.username}[/bold cyan]")

    u = fetch(f"{API}/users/{owner}", args.token)
    tid = db.upsert_target(u) if u else db.get_target_id(owner)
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
            "\n".join(f"  • {n}" for n in sorted(names)),
            title="👤 Names",
        ))
    if emails:
        added = db.save_emails(tid, list(emails))
        db.log_scan(owner, "emails", added)
        console.print(Panel.fit(
            "\n".join(f"  • {e}" for e in sorted(emails)),
            title="📧 Emails",
        ))
        console.print(f"[green]💾 {added} baru[/green]")
    else:
        console.print("[yellow]Tidak ada email.[/yellow]")


def cmd_search(args):
    console.rule(f"[bold red]🔍 Search: '{args.query}'[/bold red]")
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
        t.add_row(item["repository"]["full_name"], item["name"],
                  item["html_url"][:60])
    console.print(t)
    console.print(f"[dim]Total: {data.get('total_count', 0)}[/dim]")


def cmd_org(args):
    org, _ = parse_target(args.org)
    console.rule(f"[bold cyan]🏢 Org: {org}[/bold cyan]")
    members = fetch(
        f"{API}/orgs/{org}/public_members?per_page=100", args.token
    ) or []
    if members:
        console.print(f"[bold]Members ({len(members)}):[/bold]")
        for m in members[:50]:
            console.print(f"  • [cyan]{m['login']}[/cyan]")
    repos = fetch(
        f"{API}/orgs/{org}/repos?per_page=100&sort=updated", args.token
    ) or []
    t = Table(title=f"Repos ({len(repos)})", box=box.ROUNDED)
    for col in ("Nama", "Language", "⭐"):
        t.add_column(col)
    for r in repos[:30]:
        t.add_row(r["name"], r.get("language") or "-",
                  str(r["stargazers_count"]))
    console.print(t)


def cmd_dork(args):
    owner, _ = parse_target(args.username)
    console.rule(f"[bold yellow]🎯 Dorks: @{owner}[/bold yellow]")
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
            tid = db.upsert_target(u)
            summary["ok"] += 1

            if args.command_type == "enum":
                repos = get_user_repos(owner, args.token, limit=args.limit)
                db.save_repos(tid, repos)
                db.log_scan(owner, "batch-enum", len(repos))
                console.print(f"  → {len(repos)} repos")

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
                added = db.save_secrets(tid, all_f)
                db.log_scan(owner, "batch-secrets", added)
                summary["secrets"] += added
                console.print(f"  → {len(all_f)} findings ({added} baru)")
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            summary["fail"] += 1

    console.print(Panel.fit(
        f"✅ OK: {summary['ok']}\n"
        f"❌ Fail: {summary['fail']}\n"
        f"🔐 Secrets baru: {summary['secrets']}",
        title="Batch Summary",
    ))


def cmd_loot(args):
    db = init_db(args)
    raw = getattr(args, "target", None)
    target_filter = parse_target(raw)[0] if raw else None

    if args.action == "stats":
        s = db.stats()
        console.print(Panel.fit(
            "\n".join(f"[bold]{k:12}[/bold] {v}" for k, v in s.items()),
            title="📊 Stats",
        ))

    elif args.action == "targets":
        rows = db.query(
            "SELECT username, name, followers, public_repos, scanned_at "
            "FROM targets ORDER BY scanned_at DESC"
        )
        t = Table(title="🎯 Targets", box=box.ROUNDED)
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
        t = Table(title=f"🔐 Secrets ({len(rows)})", box=box.ROUNDED)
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
        t = Table(title=f"📧 Emails ({len(rows)})", box=box.ROUNDED)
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
        t = Table(title=f"📦 Repos ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Repo", "Language", "⭐", "🍴"):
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
        console.print(f"[green]💾 {out}[/green]")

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
        rows = db.query("SELECT target, command, findings_count, scanned_at "
                        "FROM scan_log ORDER BY scanned_at DESC LIMIT 50")
        t = Table(title="📜 Log", box=box.ROUNDED)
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
        console.print("[green]✅ DB dibersihkan.[/green]")

    db.close()


# ===================== MAIN =====================
def main():
    p = argparse.ArgumentParser(
        description="🕵️ GH-Recon v4 — GitHub Recon + Self Web Audit",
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

    at = sub.add_parser("attack", help="Audit website sendiri (localhost/domain sendiri)")
    at.add_argument("url", help="URL website sendiri, misal http://localhost:8000")
    at.add_argument("--i-own-this", action="store_true",
                    help="Konfirmasi kamu pemilik domain remote")
    at.set_defaults(func=cmd_attack)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
EOF

#!/usr/bin/env python3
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

SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z-]{10,}",
    "Google API": r"AIza[0-9A-Za-z\-_]{35}",
    "Private Key": r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----",
    "JWT": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
}

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "0.0.0.0")
WEB_UA = "GHRecon-SelfAudit/1.0"


def parse_target(value):
    value = value.strip().rstrip("/")
    m = re.match(r"(?:https?://)?([^.]+)\.github\.io(?:/|$)", value)
    if m:
        return m.group(1), None
    m = re.match(r"git@github\.com:([^/]+)/(.+?)(?:\.git)?$", value)
    if m:
        return m.group(1), m.group(2).removesuffix(".git")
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


def is_local_url(url):
    host = urlparse(url).hostname or ""
    return host in LOCAL_HOSTS or host.endswith(".local")


def web_req(url, **kw):
    kw.setdefault("timeout", 10)
    kw.setdefault("verify", False)
    kw.setdefault("allow_redirects", True)
    kw.setdefault("headers", {"User-Agent": WEB_UA})
    return requests.get(url, **kw)


def cmd_attack(args):
    url = args.url
    if not is_local_url(url) and not args.i_own_this:
        console.print("[red]Hanya localhost/.local atau pakai --i-own-this[/red]")
        sys.exit(1)

    console.rule(f"[bold red]Self Audit: {url}[/bold red]")
    try:
        r = web_req(url)
    except Exception as e:
        console.print(f"[red]Gagal konek: {e}[/red]")
        return

    h = {k.lower(): v for k, v in r.headers.items()}
    t = Table(title="Security Headers", box=box.ROUNDED)
    t.add_column("Header", style="cyan")
    t.add_column("Status")
    for k in ("strict-transport-security", "content-security-policy",
              "x-frame-options", "x-content-type-options"):
        t.add_row(k, "[green]ADA[/green]" if k in h else "[red]MISSING[/red]")
    console.print(t)

    t2 = Table(title="Exposed Files", box=box.ROUNDED)
    t2.add_column("Path", style="cyan")
    t2.add_column("Status")
    for p in ("/.env", "/.git/HEAD", "/robots.txt", "/backup.zip"):
        try:
            rp = web_req(urljoin(url, p))
            t2.add_row(p, f"[red]{rp.status_code}[/red]" if rp.status_code == 200 else str(rp.status_code))
        except Exception:
            t2.add_row(p, "ERR")
    console.print(t2)


def cmd_enum(args):
    owner, repo = parse_target(args.username)
    db = LootDB()
    if repo:
        r = fetch(f"{API}/repos/{owner}/{repo}", args.token)
        if not r:
            console.print("[red]Repo tidak ditemukan[/red]")
            return
        console.print(f"[green]{r['full_name']}[/green] | ⭐ {r['stargazers_count']}")
        return
    u = fetch(f"{API}/users/{owner}", args.token)
    if not u:
        console.print("[red]User tidak ditemukan[/red]")
        return
    tid = db.upsert_target(u)
    db.log_scan(owner, "enum", 1)
    console.print(f"[green]@{u['login']}[/green] | Repos: {u['public_repos']} | Saved id={tid}")
    db.close()


def cmd_loot(args):
    db = LootDB()
    if args.action == "stats":
        console.print(db.stats())
    elif args.action == "targets":
        rows = db.query("SELECT username, name FROM targets")
        t = Table(box=box.ROUNDED)
        t.add_column("Username")
        t.add_column("Name")
        for r in rows:
            t.add_row(r["username"], r["name"] or "-")
        console.print(t)
    elif args.action == "clear":
        for tbl in ("secrets", "emails", "repos", "targets", "scan_log"):
            db.conn.execute(f"DELETE FROM {tbl}")
        db.conn.commit()
        console.print("[green]DB cleared[/green]")
    db.close()


def main():
    p = argparse.ArgumentParser(description="GH-Recon + Self Web Audit")
    p.add_argument("--token")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("enum")
    e.add_argument("username")
    e.set_defaults(func=cmd_enum)

    a = sub.add_parser("attack")
    a.add_argument("url")
    a.add_argument("--i-own-this", action="store_true")
    a.set_defaults(func=cmd_attack)

    lt = sub.add_parser("loot")
    lt.add_argument("action", choices=["stats", "targets", "clear"])
    lt.set_defaults(func=cmd_loot)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

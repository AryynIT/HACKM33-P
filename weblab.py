#!/usr/bin/env python3
"""WebLab — Audit keamanan website sendiri (localhost / domain pribadi)."""

import socket
import ssl
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
console = Console()

UA = "GHRecon-SelfAudit/1.0"
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "0.0.0.0")


def is_local(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host in LOCAL_HOSTS or host.endswith(".local")


def guard(url: str, allow_remote: bool = False):
    if is_local(url):
        return
    if not allow_remote:
        console.print(
            "[red]❌ Hanya localhost/.local. Tambahkan --i-own-this kalau "
            "domain ini benar-benar milikmu.[/red]"
        )
        raise SystemExit(1)
    console.print(f"[yellow]⚠️ Remote target: {urlparse(url).hostname}[/yellow]")


def req(url, **kw):
    kw.setdefault("timeout", 12)
    kw.setdefault("verify", False)
    kw.setdefault("allow_redirects", True)
    kw.setdefault("headers", {"User-Agent": UA})
    return requests.get(url, **kw)


# ===================== CHECKS =====================

def check_headers(base: str):
    console.rule("[bold cyan]📋 Security Headers[/bold cyan]")
    try:
        r = req(base)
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


def check_tls(base: str):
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


def check_exposed(base: str):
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
            r = req(url)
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


def check_forms(base: str):
    console.rule("[bold cyan]📝 Forms & Inputs[/bold cyan]")
    try:
        r = req(base)
        html = r.text
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        return

    import re
    forms = re.findall(r"<form[^>]*>", html, re.I)
    inputs = re.findall(r"<input[^>]*>", html, re.I)
    console.print(f"Forms ditemukan: [bold]{len(forms)}[/bold]")
    console.print(f"Input ditemukan: [bold]{len(inputs)}[/bold]")

    if forms:
        t = Table(box=box.ROUNDED)
        t.add_column("Form tag", style="dim")
        for f in forms[:20]:
            t.add_row(f[:100])
        console.print(t)


def run_attack(url: str, allow_remote: bool = False):
    guard(url, allow_remote)
    console.rule(f"[bold red]🎯 Self-Audit: {url}[/bold red]")
    check_headers(url)
    check_tls(url)
    check_exposed(url)
    check_forms(url)
    console.print(Panel.fit(
        "[green]Audit selesai.[/green]\n"
        "Ini hanya mengecek misconfig umum, bukan exploit.",
        title="Done",
    ))

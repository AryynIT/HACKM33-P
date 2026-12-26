# ===================== SELF WEB AUDIT (dengan Loot) =====================

def is_local_url(url):
    host = urlparse(url).hostname or ""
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
    if is_local_url(url):
        return
    if not allow_remote:
        console.print("[red]Hanya localhost/LAN. Tambah --i-own-this jika domain sendiri.[/red]")
        sys.exit(1)
    console.print(f"[yellow]Remote target: {host}[/yellow]")


def cmd_attack(args):
    url = args.url
    web_guard(url, allow_remote=args.i_own_this)

    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "-"

    console.rule(f"[bold red]Self Web Audit: {url}[/bold red]")

    db = init_db(args)
    findings_count = 0
    status_code = None
    server = "-"
    powered_by = "-"
    headers_dict = {}
    exposed = []
    forms_count = 0
    inputs_count = 0

    # HEADERS
    try:
        r = web_req(url)
        status_code = r.status_code
        headers_dict = {k.lower(): v for k, v in r.headers.items()}
        server = headers_dict.get("server", "-")
        powered_by = headers_dict.get("x-powered-by", "-")

        t = Table(title="Security Headers", box=box.ROUNDED)
        t.add_column("Header", style="cyan")
        t.add_column("Status")
        t.add_column("Value", style="dim")
        score = 0
        for k, label in {
            "strict-transport-security": "HSTS",
            "content-security-policy": "CSP",
            "x-content-type-options": "X-Content-Type-Options",
            "x-frame-options": "X-Frame-Options",
            "referrer-policy": "Referrer-Policy",
        }.items():
            if k in headers_dict:
                score += 1
                t.add_row(label, "[green]ADA[/green]", headers_dict[k][:60])
            else:
                t.add_row(label, "[red]MISSING[/red]", "-")
                findings_count += 1
        console.print(t)
        console.print(f"Score: {score}/5 | Status: {status_code} | Server: {server}")
    except Exception as e:
        console.print(f"[red]Error headers: {e}[/red]")

    # EXPOSED
    t2 = Table(title="Exposed Files", box=box.ROUNDED)
    t2.add_column("Path", style="cyan")
    t2.add_column("Status")
    for p in ("/.env", "/.git/HEAD", "/robots.txt", "/backup.zip"):
        try:
            rp = web_req(urljoin(url, p))
            if rp.status_code == 200:
                exposed.append(p)
                findings_count += 1
                t2.add_row(p, "[red]200 OPEN[/red]")
            else:
                t2.add_row(p, str(rp.status_code))
        except Exception:
            t2.add_row(p, "ERR")
    console.print(t2)

    # FORMS
    try:
        html = web_req(url).text
        forms_count = len(re.findall(r"<form[^>]*>", html, re.I))
        inputs_count = len(re.findall(r"<input[^>]*>", html, re.I))
        console.print(f"Forms: {forms_count} | Inputs: {inputs_count}")
    except Exception:
        pass

    # SIMPAN KE LOOT DB
    if db:
        db.save_web_scan(
            url, scheme, host, status_code, server, powered_by,
            headers_dict, exposed, forms_count, inputs_count, findings_count,
        )
        db.log_scan(url, "attack", findings_count)
        console.print("[green]Saved ke loot.db (web_loot)[/green]")
        db.close()

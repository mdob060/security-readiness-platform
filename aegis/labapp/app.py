"""VulnPortal - a DELIBERATELY VULNERABLE web app for the AEGIS lab.

It lives only on an internal Docker network, reachable by the gateways and the
scanner, never published to the host. It gives the vulnerability scanner real
flaws to find (SQL injection against a real in-memory SQLite database,
reflected XSS, path traversal, exposed secrets, default credentials, open
redirect, missing headers) so that AEGIS can demonstrate detection -> virtual
patch -> verification.

Nothing here touches the real machine: files come from a small virtual file
system and the "ping" tool only *simulates* command execution.
"""
from __future__ import annotations

import html
import os
import posixpath
import secrets
import sqlite3

from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

VFS = {
    "/srv/files/report-2026.pdf": "%PDF-1.4 quarterly report (demo)",
    "/srv/files/brochure.txt": "Welcome to our services.",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
    "/etc/hostname": "vulnportal\n",
}
SECRETS_ENV = "DB_PASSWORD=Sup3rS3cret!\nAWS_SECRET_ACCESS_KEY=AKIA-DEMO-NOT-REAL\nJWT_SECRET=changeme\n"
BANNER = {"server": "Apache/2.4.29 (Ubuntu)", "x-powered-by": "PHP/7.2.24",
          "access-control-allow-origin": "*"}


def make_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("""
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
        INSERT INTO users(username,password,role) VALUES ('admin','admin','administrator'),
               ('alice','Wonderland#2026','customer'), ('bob','B0b-Secure-99','customer');
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
        INSERT INTO products(name,price) VALUES ('Savings account',0),('Gold card',49.5),('Travel insurance',19.9);
    """)
    return db


def page(title: str, body: str, name: str) -> HTMLResponse:
    doc = f"""<!doctype html><html><head><title>{title} - {name}</title></head>
<body style="font-family:sans-serif;max-width:760px;margin:40px auto">
<h1>{name}</h1><nav><a href="/">Home</a> | <a href="/products?id=1">Products</a> |
<a href="/search?q=card">Search</a> | <a href="/download?file=report-2026.pdf">Reports</a> |
<a href="/login">Login</a> | <a href="/redirect?next=/">Continue</a> | <a href="/tools/ping?host=8.8.8.8">Network tool</a></nav>
<hr>{body}</body></html>"""
    return HTMLResponse(doc, headers=BANNER)


def create_app(name: str | None = None) -> FastAPI:
    name = name or os.environ.get("LAB_NAME", "VulnPortal")
    app = FastAPI(title="VulnPortal (deliberately vulnerable lab app)", docs_url=None, redoc_url=None)
    db = make_db()

    @app.get("/")
    async def home():
        return page("Home", "<p>Online services portal. <b>Lab target - intentionally vulnerable.</b></p>"
                    "<form action='/search'><input name='q'><button>Search</button></form>", name)

    @app.get("/healthz")
    async def healthz():
        return {"ok": True}

    @app.get("/products")
    async def products(id: str = "1"):
        try:  # VULN: SQL built by concatenation
            rows = db.execute(f"SELECT name, price FROM products WHERE id = {id}").fetchall()
        except sqlite3.Error as exc:
            return page("Error", f"<pre>sqlite3.OperationalError: {html.escape(str(exc))}\nquery failed</pre>", name)
        items = "".join(f"<li>{html.escape(n)} - {p}</li>" for n, p in rows) or "<li>no product</li>"
        return page("Products", f"<ul>{items}</ul>", name)

    @app.get("/search")
    async def search(q: str = ""):
        # VULN: reflected without encoding
        return page("Search", f"<p>Results for: {q}</p><p>0 matches.</p>", name)

    @app.get("/download")
    async def download(file: str = ""):
        # VULN: path traversal (against a virtual file system)
        target = posixpath.normpath(posixpath.join("/srv/files", file))
        if target in VFS:
            return PlainTextResponse(VFS[target], headers=BANNER)
        return PlainTextResponse("file not found", status_code=404, headers=BANNER)

    @app.get("/login")
    async def login_form():
        return page("Login", "<form method='post' action='/login'><input name='username' placeholder='username'>"
                    "<input name='password' type='password'><button>Sign in</button></form>", name)

    @app.post("/login")
    async def login(username: str = Form(""), password: str = Form("")):
        q = f"SELECT username, role FROM users WHERE username = '{username}' AND password = '{password}'"
        try:  # VULN: SQL injection + plaintext passwords + default admin/admin
            row = db.execute(q).fetchone()
        except sqlite3.Error as exc:
            return page("Error", f"<pre>sqlite3.OperationalError: {html.escape(str(exc))}</pre>", name)
        if not row:
            return page("Login", "<p>Invalid username or password</p>", name)
        r = page("Dashboard", f"<p>Welcome {html.escape(row[0])} (role: {row[1]})</p>", name)
        r.headers.append("set-cookie", f"session={secrets.token_hex(8)}; Path=/")  # VULN: no HttpOnly/SameSite
        return r

    @app.get("/redirect")
    async def redirect(next: str = "/"):
        return RedirectResponse(next, status_code=302, headers=BANNER)  # VULN: open redirect

    @app.get("/tools/ping")
    async def ping(host: str = "127.0.0.1"):
        # VULN (simulated): command injection. Nothing is executed.
        out = f"PING {host.split(';')[0].split('|')[0].strip()}: 3 packets transmitted, 3 received\n"
        for sep in (";", "|", "&&", "$("):
            if sep in host and any(c in host.split(sep, 1)[1] for c in ("id", "whoami")):
                out += "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
                break
        return page("Ping", f"<pre>{html.escape(out)}</pre>", name)

    @app.get("/.env")
    async def env():
        return PlainTextResponse(SECRETS_ENV, headers=BANNER)

    @app.get("/.git/config")
    async def git():
        return PlainTextResponse("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@internal:portal.git\n",
                                 headers=BANNER)

    @app.get("/backup.sql")
    async def backup():
        return Response("-- dump\nINSERT INTO users VALUES (1,'admin','admin');\n", media_type="text/plain", headers=BANNER)

    return app


def app_factory() -> FastAPI:
    return create_app()

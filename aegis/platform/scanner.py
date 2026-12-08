"""Attack-simulation scanner with automatic virtual patching (Strix-style).

Only targets registered in the tenant's own inventory can be scanned (apps and
assets): registering a target is the authorisation to test it.

Web targets: crawl -> discover endpoints/parameters -> probe each parameter
with safe, non-destructive payloads (SQLi error/boolean, reflected XSS marker,
path traversal, simulated command injection, open redirect) -> check login
forms (default credentials, SQLi auth bypass), exposed files, headers, banners,
cookies and CORS.

Network targets (assets): TCP connect scan of common ports + risky-service
rules (telnet, SMB, RDP, exposed databases, Docker API...).

Network discovery (networks): sweep a real CIDR the tenant registered (at most
/22), find live hosts (an open port or a TCP reset both prove a host is up),
port-scan each one, and add/refresh them in the asset inventory with findings.

A scan can go ``direct`` to the upstream (how exposed is the code itself) or
through the ``gateway`` (what an attacker on the internet really reaches).
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import re
import secrets
import socket
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import httpx
from sqlalchemy import select

from aegis.db.models import Asset, Finding, FirewallRule, Network, Organization, ProtectedApp, Scan, VirtualPatch
from aegis.platform.intel import RISKY_PORTS, SCAN_PORTS, SERVICE_NAMES, describe

SQL_ERRORS = re.compile(r"(sql syntax|sqlite3?\.|operationalerror|unclosed quotation|pg::|psql:|ora-\d{5}|"
                        r"mysql_fetch|syntax error at or near|unterminated quoted string)", re.I)
SENSITIVE_PATHS = ["/.env", "/.git/config", "/backup.sql", "/config.php.bak", "/server-status", "/phpinfo.php"]
SENSITIVE_MARKERS = re.compile(r"(DB_PASSWORD|SECRET|\[core\]|INSERT INTO|<title>phpinfo|Apache Server Status)", re.I)
FILE_PARAMS = re.compile(r"^(file|path|doc|document|page|template|download|name|filename)$", re.I)
CMD_PARAMS = re.compile(r"^(host|ip|cmd|command|target|addr|address|ping)$", re.I)
REDIRECT_PARAMS = re.compile(r"^(next|url|redirect|return|returnto|return_url|goto|dest|continue)$", re.I)
LOGIN_OK = re.compile(r"(welcome|logout|dashboard|signed in|my account)", re.I)
SEV_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
UA = "AEGIS-Scanner/3.0 (+authorized assessment)"
MAX_DISCOVERY_HOSTS = 1024  # a /22
SWEEP_PORTS = [22, 80, 443, 445, 3389, 139, 53, 8080, 21, 23, 5900, 3306, 9100, 631, 554, 8443]
TARGET_MODELS = {"app": ProtectedApp, "asset": Asset, "network": Network}


@dataclass
class Endpoint:
    method: str
    path: str
    params: dict[str, str] = field(default_factory=dict)
    login: bool = False


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action") or "", "method": (a.get("method") or "get").upper(), "inputs": {}}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            self._form["inputs"][a["name"]] = (a.get("type") or "text").lower()

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


@dataclass
class Probe:
    status: int
    text: str
    headers: httpx.Headers
    blocked: bool


class ScanRunner:
    def __init__(self, node, scan_id: int, *, max_pages: int = 20):
        self.node = node
        self.db = node.db
        self.scan_id = scan_id
        self.max_pages = max_pages
        self.lines: list[dict] = []
        self.found: list[dict] = []
        self.probes = 0
        self.blocked = 0
        self._last_flush = 0.0
        self.token = secrets.token_hex(16)

    # ------------------------------------------------------------------ transcript
    async def say(self, text: str, kind: str = "info", force: bool = False) -> None:
        self.lines.append({"t": round(time.time(), 2), "kind": kind, "text": text})
        if force or time.time() - self._last_flush > 0.4:
            await self.flush()

    async def flush(self, **fields) -> None:
        self._last_flush = time.time()
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                sc = await s.get(Scan, self.scan_id)
                sc.lines = list(self.lines[-400:])
                sc.probes = self.probes
                for k, v in fields.items():
                    setattr(sc, k, v)

    # ------------------------------------------------------------------ http
    async def req(self, method: str, url: str, **kw) -> Probe | None:
        self.probes += 1
        headers = {"user-agent": UA, "x-aegis-scanner": self.node.scanner_token}
        try:
            r = await self.node.client.request(method, url, headers=headers, timeout=6, **kw)
        except httpx.HTTPError:
            return None
        blocked = r.headers.get("x-aegis-waf") == "blocked"
        if blocked:
            self.blocked += 1
        return Probe(r.status_code, r.text[:200_000], r.headers, blocked)

    def add(self, check: str, endpoint: str, param: str, evidence: str) -> None:
        if any(f["check"] == check and f["endpoint"] == endpoint and f["param"] == param for f in self.found):
            return
        self.found.append({"check": check, "endpoint": endpoint, "param": param, "evidence": evidence[:500]})

    # ------------------------------------------------------------------ run
    async def run(self) -> None:
        async with self.db.sessions() as s:
            sc = await s.get(Scan, self.scan_id)
            org = await s.get(Organization, sc.org_id)
            target = await s.get(TARGET_MODELS[sc.target_type], sc.target_id)
        t0 = time.time()
        try:
            await self.flush(status="running")
            if sc.target_type == "app":
                base = (self.node.gateway_url(org.slug, target.slug) if sc.route == "gateway"
                        else target.upstream.rstrip("/"))
                await self.say(f"$ aegis-scan --target {base} --route {sc.route} --tenant {org.slug}", "cmd", True)
                await self.web_scan(base)
            elif sc.target_type == "network":
                await self.say(f"$ aegis-scan --target {target.cidr} --mode discovery --tenant {org.slug}", "cmd", True)
                await self.discover(target)
            else:
                await self.say(f"$ aegis-scan --target {target.host} --mode network --tenant {org.slug}", "cmd", True)
                await self.net_scan(target)
            stats = await (self.store_discovery(sc, org, target) if sc.target_type == "network"
                           else self.store(sc, org, target))
            score = max(0, 100 - sum(SEV_WEIGHT[describe(f["check"])["severity"]] for f in self.found))
            await self.say(f"done in {time.time() - t0:.1f}s - {self.probes} probes, {len(self.found)} "
                           f"vulnerabilit{'y' if len(self.found) == 1 else 'ies'}, {self.blocked} blocked by WAF, "
                           f"score {score}/100", "done", True)
            await self.flush(status="done", finished_at=time.time(), score=score,
                             summary={"found": len(self.found), "blocked": self.blocked, **stats,
                                      "by_severity": _count_sev(self.found)})
            await self.node.emit("scan", f"scan #{self.scan_id} of {sc.target_label} ({sc.route}): "
                                 f"{len(self.found)} finding(s), score {score}/100",
                                 severity="medium" if self.found else "info", org_id=org.id,
                                 data={"scan_id": self.scan_id, "score": score}, audit=True)
        except Exception as exc:  # pragma: no cover - defensive
            await self.say(f"scan failed: {exc}", "error", True)
            await self.flush(status="failed", finished_at=time.time())

    # ------------------------------------------------------------------ web
    async def web_scan(self, base: str) -> None:
        await self.say("[1/4] crawling and mapping the attack surface...", "phase", True)
        endpoints = await self.crawl(base)
        await self.say(f"      {len(endpoints)} endpoint(s) discovered: "
                       + ", ".join(sorted({e.path for e in endpoints}))[:300], "info")
        await self.say("[2/4] injecting payloads (SQLi, XSS, traversal, command, redirect)...", "phase", True)
        for ep in endpoints:
            before = len(self.found)
            if ep.login:
                await self.login_checks(base, ep)
            for param in list(ep.params):
                await self.param_checks(base, ep, param)
            new = self.found[before:]
            label = f"{ep.method} {ep.path}"
            if new:
                for f in new:
                    await self.say(f"→ {label:<26} {describe(f['check'])['title_en']:<34} FOUND"
                                   + (f"  [{f['param']}]" if f["param"] else ""), "found")
            elif ep.params or ep.login:
                await self.say(f"→ {label:<26} {'ok':<34}", "ok")
        await self.say("[3/4] probing for exposed files and secrets...", "phase", True)
        for path in SENSITIVE_PATHS:
            r = await self.req("GET", base + path)
            if r and r.status == 200 and SENSITIVE_MARKERS.search(r.text):
                self.add("sensitive_file", path, "", r.text[:120])
                await self.say(f"→ GET {path:<22} {'Sensitive file exposed':<34} FOUND", "found")
        await self.say("[4/4] reviewing security headers, banners, cookies, CORS...", "phase", True)
        r = await self.req("GET", base + "/")
        if r and not r.blocked:
            h = r.headers
            missing = [x for x in ("content-security-policy", "x-frame-options", "x-content-type-options",
                                   "referrer-policy") if x not in h]
            if missing:
                self.add("headers", "/", "", "missing: " + ", ".join(missing))
                await self.say(f"→ GET /{'':<22} {'Missing security headers':<34} FOUND", "found")
            banner = " ".join(x for x in (h.get("server", ""), h.get("x-powered-by", "")) if re.search(r"\d", x))
            if banner:
                self.add("banner", "/", "", banner)
                await self.say(f"→ GET /{'':<22} {'Server version disclosure':<34} FOUND", "found")
            if h.get("access-control-allow-origin") == "*":
                self.add("cors", "/", "", "Access-Control-Allow-Origin: *")
                await self.say(f"→ GET /{'':<22} {'Permissive CORS policy':<34} FOUND", "found")

    async def crawl(self, base: str) -> list[Endpoint]:
        root = urlsplit(base + "/")
        prefix = root.path
        seen_pages: set[str] = set()
        queue = ["/"]
        eps: dict[tuple, Endpoint] = {}
        while queue and len(seen_pages) < self.max_pages:
            rel = queue.pop(0)
            if rel in seen_pages:
                continue
            seen_pages.add(rel)
            r = await self.req("GET", base + rel)
            if not r or r.status >= 400 or "html" not in r.headers.get("content-type", ""):
                continue
            p = _Parser()
            with contextlib.suppress(Exception):
                p.feed(r.text)
            for href in p.links:
                u = urlsplit(urljoin(base + rel, href))
                if u.netloc != root.netloc or not u.path.startswith(prefix.rstrip("/")):
                    continue
                path = "/" + u.path[len(prefix):].lstrip("/") if prefix != "/" else u.path
                params = dict(parse_qsl(u.query, keep_blank_values=True))
                key = ("GET", path, tuple(sorted(params)))
                if key not in eps:
                    eps[key] = Endpoint("GET", path, params)
                if path not in seen_pages and len(queue) < 50:
                    queue.append(path + (f"?{u.query}" if u.query else "") if not params else path)
            for f in p.forms:
                u = urlsplit(urljoin(base + rel, f["action"] or rel))
                if u.netloc != root.netloc:
                    continue
                path = "/" + u.path[len(prefix):].lstrip("/") if prefix != "/" else u.path
                login = "password" in f["inputs"].values()
                params = {k: ("" if t == "password" else "test") for k, t in f["inputs"].items()}
                key = (f["method"], path, tuple(sorted(params)))
                eps.setdefault(key, Endpoint(f["method"], path, params, login))
        return list(eps.values())

    async def send(self, base: str, ep: Endpoint, params: dict) -> Probe | None:
        if ep.method == "POST":
            return await self.req("POST", base + ep.path, data=params)
        return await self.req("GET", base + ep.path + "?" + urlencode(params))

    async def param_checks(self, base: str, ep: Endpoint, param: str) -> None:
        if ep.login:
            return
        orig = ep.params[param] or "1"
        # SQL injection: error based, then boolean based
        r = await self.send(base, ep, {**ep.params, param: orig + "'"})
        if r and not r.blocked and SQL_ERRORS.search(r.text):
            self.add("sqli", ep.path, param, "database error after a single quote: "
                     + SQL_ERRORS.search(r.text).group(0))
        else:
            t = await self.send(base, ep, {**ep.params, param: f"{orig} OR 1=1"})
            f = await self.send(base, ep, {**ep.params, param: f"{orig} AND 1=2"})
            if t and f and not t.blocked and not f.blocked and t.status == 200 and len(t.text) - len(f.text) > 20:
                self.add("sqli", ep.path, param, "boolean condition changes the result set "
                         f"(true={len(t.text)}B, false={len(f.text)}B)")
        # reflected XSS
        marker = f"aegis{secrets.token_hex(3)}"
        payload = f"\"><svg/onload=alert('{marker}')>"
        r = await self.send(base, ep, {**ep.params, param: payload})
        if r and not r.blocked and payload in r.text:
            self.add("xss", ep.path, param, f"payload reflected unencoded: {payload}")
        # path traversal
        if FILE_PARAMS.match(param) or re.search(r"\.\w{2,4}$", orig):
            r = await self.send(base, ep, {**ep.params, param: "../../../../etc/passwd"})
            if r and not r.blocked and "root:x:0:0" in r.text:
                self.add("traversal", ep.path, param, "../../../../etc/passwd returned root:x:0:0")
        # command injection (detection only - looks for the output of `id`)
        if CMD_PARAMS.match(param):
            r = await self.send(base, ep, {**ep.params, param: f"{orig};id"})
            if r and not r.blocked and re.search(r"uid=\d+\(", r.text):
                self.add("cmdi", ep.path, param, "';id' executed: " + re.search(r"uid=\d+\([^)]*\)", r.text).group(0))
        # open redirect
        if REDIRECT_PARAMS.match(param):
            r = await self.send(base, ep, {**ep.params, param: "https://evil.example/phish"})
            if r and not r.blocked and r.status in (301, 302, 303, 307, 308) \
                    and "evil.example" in r.headers.get("location", ""):
                self.add("open_redirect", ep.path, param, "Location: " + r.headers.get("location", ""))

    async def login_checks(self, base: str, ep: Endpoint) -> None:
        names = list(ep.params)
        user_f = next((n for n in names if re.search(r"user|login|email", n, re.I)), names[0] if names else "username")
        pass_f = next((n for n, v in ep.params.items() if re.search(r"pass", n, re.I)), "password")
        wrong = await self.send(base, ep, {user_f: "aegis-nobody", pass_f: secrets.token_hex(6)})
        wrong_len = len(wrong.text) if wrong else 0

        def success(r: Probe | None) -> bool:
            return bool(r and not r.blocked and r.status < 400 and LOGIN_OK.search(r.text)
                        and abs(len(r.text) - wrong_len) > 5)

        r = await self.send(base, ep, {user_f: "admin' --", pass_f: "x"})
        if success(r):
            self.add("sqli_auth", ep.path, user_f, "logged in with username \"admin' --\"")
        elif r and not r.blocked and SQL_ERRORS.search(r.text):
            self.add("sqli", ep.path, user_f, "database error from the login query")
        r = await self.send(base, ep, {user_f: "admin", pass_f: "admin"})
        if success(r):
            self.add("default_creds", ep.path, "", "admin / admin accepted")
            cookie = r.headers.get("set-cookie", "")
            if cookie and ("httponly" not in cookie.lower() or "samesite" not in cookie.lower()):
                self.add("cookie_flags", ep.path, "", "Set-Cookie: " + cookie[:120])

    # ------------------------------------------------------------------ network
    async def tcp_ports(self, host: str, ports: list[int], timeout: float = 0.8,
                        sem: asyncio.Semaphore | None = None) -> tuple[list[int], bool]:
        """TCP connect scan. Returns (open ports, host answered). A refused connection
        (TCP RST) also proves the host is alive."""
        connect = getattr(self.node, "port_probe", None)
        if connect:  # tests inject a fake network
            self.probes += len(ports)
            found = sorted(set(await connect(host, list(ports))) & set(ports))
            return found, bool(found)
        sem = sem or asyncio.Semaphore(40)
        open_ports: list[int] = []
        alive = False

        async def probe(port: int) -> None:
            nonlocal alive
            async with sem:
                self.probes += 1
                try:
                    _r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
                    open_ports.append(port)
                    alive = True
                    w.close()
                    with contextlib.suppress(Exception):
                        await w.wait_closed()
                except ConnectionRefusedError:
                    alive = True
                except (TimeoutError, OSError):
                    pass

        await asyncio.gather(*(probe(p) for p in ports))
        return sorted(open_ports), alive or bool(open_ports)

    def evaluate_ports(self, host: str, open_ports: list[int]) -> list[str]:
        out = []
        for p in open_ports:
            if p in RISKY_PORTS:
                svc, check, _cvss = RISKY_PORTS[p]
                self.add(check, f"{host}:{p}", str(p), f"{svc} reachable on {host}:{p}")
                out.append(f"→ {host}:{p:<6} {svc:<22} {describe(check)['title_en']:<36} FOUND")
            else:
                out.append(f"→ {host}:{p:<6} {SERVICE_NAMES.get(p, 'tcp'):<22} ok")
        return out

    async def net_scan(self, asset: Asset) -> None:
        host = asset.host
        await self.say(f"[1/2] TCP connect scan of {len(SCAN_PORTS)} common ports on {host}...", "phase", True)
        open_ports, _alive = await self.tcp_ports(host, SCAN_PORTS)
        self.open_ports = open_ports
        listing = ", ".join(f"{p}/{SERVICE_NAMES.get(p, 'tcp')}" for p in open_ports) or "none"
        await self.say(f"      open: {listing}", "info", True)
        await self.say("[2/2] evaluating exposure against zero-trust policy...", "phase", True)
        for line in self.evaluate_ports(host, open_ports):
            await self.say(line, "found" if line.endswith("FOUND") else "ok")

    async def discover(self, net: Network) -> None:
        """Sweep a real network: live hosts -> full port scan -> inventory."""
        network = ipaddress.ip_network(net.cidr, strict=False)
        hosts = [str(h) for h in (network.hosts() if network.num_addresses > 2 else network)]
        if len(hosts) > MAX_DISCOVERY_HOSTS:
            await self.say(f"refusing to sweep {len(hosts)} addresses (max {MAX_DISCOVERY_HOSTS}, a /22)", "error", True)
            self.hosts = {}
            return
        await self.say(f"[1/3] host discovery: {len(hosts)} address(es) in {network} "
                       f"x {len(SWEEP_PORTS)} ports (TCP connect + RST)...", "phase", True)
        sem = asyncio.Semaphore(256)
        live: dict[str, list[int]] = {}

        async def sweep(h: str) -> None:
            ports, alive = await self.tcp_ports(h, SWEEP_PORTS, timeout=0.6, sem=sem)
            if alive:
                live[h] = ports
                await self.say(f"      host up: {h}" + (f"  ({', '.join(map(str, ports))})" if ports else ""), "info")

        await asyncio.gather(*(sweep(h) for h in hosts))
        await self.say(f"      {len(live)} live host(s)", "info", True)
        await self.say(f"[2/3] port scan of {len(SCAN_PORTS)} services on every live host...", "phase", True)
        rest = [p for p in SCAN_PORTS if p not in SWEEP_PORTS]

        async def full(h: str) -> None:
            more, _ = await self.tcp_ports(h, rest, sem=sem)
            live[h] = sorted(set(live[h]) | set(more))

        await asyncio.gather(*(full(h) for h in live))
        await self.say("[3/3] evaluating exposure and updating the asset inventory...", "phase", True)
        loop = asyncio.get_running_loop()
        self.hosts = {}
        for h in sorted(live, key=lambda x: ipaddress.ip_address(x)):
            name = h
            with contextlib.suppress(Exception):
                name = (await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, h), 1.0))[0]
            self.hosts[h] = {"ports": live[h], "name": name}
            for line in self.evaluate_ports(h, live[h]):
                await self.say(line, "found" if line.endswith("FOUND") else "ok")

    @staticmethod
    def guess_kind(ports: list[int]) -> tuple[str, str]:
        ps = set(ports)
        if ps & {3389, 445, 139}:
            return "workstation" if 80 not in ps else "server", "Windows"
        if ps & {9100, 631}:
            return "printer", ""
        if 554 in ps:
            return "camera", ""
        if ps & {53} and ps & {80, 443}:
            return "router", ""
        if 22 in ps:
            return "server", "Linux/Unix"
        return "server", ""

    # ------------------------------------------------------------------ persistence
    async def store(self, sc: Scan, org: Organization, target) -> dict:
        """Upsert findings (one row per target/check/endpoint/param) and verify old ones."""
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                return await self._persist(s, sc, org, sc.target_type, sc.target_id, self.found,
                                           getattr(self, "open_ports", []))

    async def store_discovery(self, sc: Scan, org: Organization, net: Network) -> dict:
        totals = {"new": 0, "reopened": 0, "verified": 0, "hosts": 0, "assets_added": 0}
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                known = {a.host: a for a in (await s.execute(
                    select(Asset).where(Asset.org_id == org.id))).scalars().all()}
                for host, info in getattr(self, "hosts", {}).items():
                    a = known.get(host)
                    if a is None:
                        kind, os_ = self.guess_kind(info["ports"])
                        label = info["name"] if info["name"] != host else f"{kind}-{host.split('.')[-1]}"
                        a = Asset(org_id=org.id, network_id=net.id, name=label[:80], host=host, kind=kind, os=os_,
                                  criticality=3)
                        s.add(a)
                        await s.flush()
                        totals["assets_added"] += 1
                    elif a.network_id is None:
                        a.network_id = net.id
                    found = [f for f in self.found if f["endpoint"].startswith(f"{host}:")]
                    st = await self._persist(s, sc, org, "asset", a.id, found, info["ports"])
                    for k in ("new", "reopened", "verified"):
                        totals[k] += st[k]
                    totals["hosts"] += 1
        await self.say(f"      inventory: {totals['hosts']} host(s), {totals['assets_added']} new asset(s)", "info", True)
        return totals

    async def _persist(self, s, sc: Scan, org: Organization, target_type: str, target_id: int,
                       found_list: list[dict], open_ports: list[int]) -> dict:
        now = time.time()
        new = reopened = verified = 0
        existing = (await s.execute(select(Finding).where(
            Finding.target_type == target_type, Finding.target_id == target_id))).scalars().all()
        index = {(f.check, f.endpoint, f.param): f for f in existing}
        seen = set()
        for f in found_list:
            key = (f["check"], f["endpoint"], f["param"])
            seen.add(key)
            meta = describe(f["check"])
            row = index.get(key)
            if row is None:
                s.add(Finding(org_id=org.id, scan_id=sc.id, target_type=target_type,
                              target_id=target_id, check=f["check"], title=meta["title_en"],
                              severity=meta["severity"], cvss=meta["cvss"], cwe=meta.get("cwe", ""),
                              attack=meta.get("attack", ""), endpoint=f["endpoint"], param=f["param"],
                              evidence=f["evidence"], fix=meta.get("fix_en", ""), status="open",
                              created_at=now))
                new += 1
            else:
                row.scan_id, row.evidence = sc.id, f["evidence"]
                if row.status in ("mitigated", "fixed"):
                    row.status = "open" if row.patch_id is None else "patched"
                    reopened += 1
        for key, row in index.items():
            if key in seen or row.status in ("accepted",):
                continue
            # not reproduced by this scan
            if sc.route == "direct" or target_type == "asset":
                if row.status != "fixed":
                    row.status, verified = "fixed", verified + 1
            elif row.status in ("open", "patched"):
                row.status = "mitigated" if row.patch_id else "fixed"
                verified += 1
        if target_type == "asset":
            asset = await s.get(Asset, target_id)
            asset.open_ports = list(open_ports)
            asset.last_scan = now
            worst = max((describe(f["check"])["cvss"] for f in found_list), default=0.0)
            asset.risk = round(min(100.0, worst * 10 * (0.6 + asset.criticality * 0.08)), 1)
        return {"new": new, "reopened": reopened, "verified": verified}


def _count_sev(found: list[dict]) -> dict:
    out: dict[str, int] = {}
    for f in found:
        sev = describe(f["check"])["severity"]
        out[sev] = out.get(sev, 0) + 1
    return out


# ---------------------------------------------------------------------- remediation
async def remediate(node, finding_ids: list[int], actor: str) -> list[dict]:
    """Apply the shield for each finding: WAF virtual patch, header hardening or firewall policy."""
    done = []
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            for fid in finding_ids:
                f = await s.get(Finding, fid)
                if f is None or f.status not in ("open",):
                    continue
                kind = describe(f.check).get("patch", "")
                note = ""
                if f.target_type == "app" and kind in ("sqli", "xss", "traversal", "cmdi", "path_block",
                                                       "creds", "redirect"):
                    vp = VirtualPatch(org_id=f.org_id, app_id=f.target_id, finding_id=f.id, kind=kind,
                                      path=f.endpoint, param=f.param if kind not in ("creds", "path_block") else "",
                                      description=f"{f.title} on {f.endpoint}" + (f" [{f.param}]" if f.param else ""),
                                      created_by=actor)
                    s.add(vp)
                    await s.flush()
                    f.patch_id = vp.id
                    note = {"sqli": "positive input policy (blocks SQL metacharacters)",
                            "xss": "HTML metacharacters rejected", "traversal": "file name allow-list",
                            "cmdi": "host must be a hostname/IP", "path_block": "path no longer exposed",
                            "creds": "default credentials refused", "redirect": "external redirects refused"}[kind]
                elif f.target_type == "app" and kind == "headers":
                    app = await s.get(ProtectedApp, f.target_id)
                    app.harden_headers = True
                    f.patch_id = -1
                    note = "security headers injected, banners stripped, cookie flags enforced"
                elif f.target_type == "asset" and kind == "firewall":
                    asset = await s.get(Asset, f.target_id)
                    port = int(f.param) if f.param.isdigit() else None
                    rule = FirewallRule(org_id=f.org_id, network_id=asset.network_id, asset_id=asset.id,
                                        action="drop", proto="tcp", port=port, src="any", dst=asset.host,
                                        reason=f"{f.title} ({asset.host}:{port})", finding_id=f.id, created_by=actor)
                    s.add(rule)
                    await s.flush()
                    f.patch_id = rule.id
                    note = "micro-segmentation rule generated (export as nftables)"
                else:
                    continue
                f.status = "patched"
                done.append({"finding_id": f.id, "check": f.check, "endpoint": f.endpoint, "param": f.param,
                             "kind": kind, "note": note, "target_type": f.target_type, "target_id": f.target_id})
    if done:
        await node.refresh_cache(force=True)
        await node.audit(actor, "virtual_patch", findings=[d["finding_id"] for d in done])
    return done

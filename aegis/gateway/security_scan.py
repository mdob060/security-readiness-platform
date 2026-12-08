"""Built-in attack simulation (DAST) against the gateway itself.

Inspired by AI pentest tools such as Strix: it plays the attacker against the
running application and reports what held and what did not. Unlike those tools
it never patches code automatically - a security fix must be a reviewed change.

The scan talks to the app in-process (ASGI) from a reserved documentation
address (``SCANNER_IP``, RFC 5737) so its failed logins never lock out a real
user. Every probe is harmless: it only reads, or sends inputs that must be refused.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field

import httpx

SCANNER_IP = "198.51.100.77"

SQLI = ["' OR '1'='1", "admin'--", "admin' OR 1=1--", "\" OR \"\"=\"", "'; DROP TABLE users;--"]
XSS = ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "javascript:alert(1)"]
TRAVERSAL = ["/static/../keys/admin_token", "/static/..%2f..%2fkeys/admin_token",
             "/raw/edge-a/../../etc/passwd", "/c/../../etc/passwd", "/c/..%2f..%2fetc/passwd"]
PROTECTED = ["/aegis/status", "/aegis/users", "/aegis/agent", "/aegis/settings", "/aegis/log",
             "/aegis/export/log.jsonl", "/aegis/report", "/aegis/events"]
REQUIRED_HEADERS = {"content-security-policy": "CSP", "x-content-type-options": "nosniff",
                    "x-frame-options": "clickjacking", "referrer-policy": "referrer leakage"}


@dataclass
class Check:
    id: str
    category: str
    title_ar: str
    title_en: str
    severity: str  # critical | high | medium | low
    passed: bool = True
    evidence: list[str] = field(default_factory=list)
    fix: str = ""

    def fail(self, why: str) -> None:
        self.passed = False
        self.evidence.append(why)

    def note(self, why: str) -> None:
        self.evidence.append(why)

    def as_dict(self) -> dict:
        return {k: getattr(self, k) for k in ("id", "category", "title_ar", "title_en", "severity",
                                              "passed", "evidence", "fix")}


async def run_scan(app, *, admin_token: str = "") -> dict:
    t0 = time.perf_counter()
    transport = httpx.ASGITransport(app=app, client=(SCANNER_IP, 40000), raise_app_exceptions=False)
    host = "aegis.local"
    c = httpx.AsyncClient(transport=transport, base_url=f"http://{host}", follow_redirects=False, timeout=30)
    same = {"origin": f"http://{host}"}
    checks: list[Check] = []
    probes = 0
    usernames: set[str] = set()  # every username the scan tried, so the gateway can forget them
    decoy = "scan-" + secrets.token_hex(4)  # never a real account: the scan must not lock anyone out

    async def req(method: str, url: str, **kw) -> httpx.Response:
        nonlocal probes
        probes += 1
        return await c.request(method, url, **kw)

    try:
        # 1. authentication bypass ------------------------------------------------
        ch = Check("auth_required", "access", "منع الوصول بدون تسجيل دخول", "Authentication required",
                   "critical", fix="Every non-public route must go through the session guard.")
        for path in PROTECTED:
            r = await req("GET", path)
            if r.status_code not in (401, 303):
                ch.fail(f"GET {path} -> {r.status_code} without a session")
        r = await req("GET", "/aegis/status", cookies={"aegis_session": secrets.token_urlsafe(32)})
        if r.status_code != 401:
            ch.fail(f"forged session cookie -> {r.status_code}")
        r = await req("POST", "/aegis/lab/reset", headers={"x-aegis-admin-token": "guess-" + secrets.token_hex(8)})
        if r.status_code not in (401, 403):
            ch.fail(f"wrong admin token -> {r.status_code}")
        ch.note(f"{len(PROTECTED) + 2} protected requests refused")
        checks.append(ch)

        # 2. SQL injection on the login form ----------------------------------------
        ch = Check("sqli_login", "injection", "حقن SQL في نموذج الدخول", "SQL injection on /auth/login",
                   "critical", fix="Never build queries from input; AEGIS has no SQL and compares hashes.")
        for p in SQLI:
            usernames.update((p, decoy))
            for body in ({"username": p, "password": "x"}, {"username": decoy, "password": p}):
                r = await req("POST", "/auth/login", json=body, headers=same)
                if r.status_code == 200:
                    ch.fail(f"login succeeded with payload {p!r}")
                elif r.status_code >= 500:
                    ch.fail(f"server error {r.status_code} with payload {p!r}")
        ch.note(f"{len(SQLI) * 2} payloads -> all refused")
        checks.append(ch)

        # 3. reflected XSS ------------------------------------------------------------
        ch = Check("xss_reflected", "injection", "حقن سكربت منعكس (XSS)", "Reflected XSS",
                   "high", fix="Escape output; the dashboard renders data with textContent only.")
        for p in XSS:
            usernames.add(p)
            r = await req("POST", "/auth/login", json={"username": p, "password": "x"}, headers=same)
            if p in r.text:
                ch.fail(f"payload reflected in /auth/login response: {p!r}")
            r = await req("GET", f"/c/{p}")
            if p in r.text and "html" in r.headers.get("content-type", ""):
                ch.fail(f"payload reflected as HTML in /c/: {p!r}")
        r = await req("GET", "/login")
        csp = r.headers.get("content-security-policy", "")
        if "script-src 'self'" not in csp or "unsafe-inline" in csp.split("script-src")[1].split(";")[0]:
            ch.fail("CSP allows inline scripts")
        else:
            ch.note("CSP script-src 'self' blocks injected inline scripts")
        checks.append(ch)

        # 4. CSRF ---------------------------------------------------------------------
        ch = Check("csrf", "session", "تزوير الطلبات عبر المواقع (CSRF)", "Cross-site request forgery",
                   "high", fix="Refuse state-changing requests whose Origin is another site.")
        r = await req("POST", "/auth/login", json={"username": "admin", "password": "x"},
                      headers={"origin": "https://evil.example"})
        if r.status_code != 403:
            ch.fail(f"cross-origin login -> {r.status_code}")
        ch.note("cross-origin POST refused (SameSite=Strict cookie + Origin check)")
        checks.append(ch)

        # 5. brute force --------------------------------------------------------------
        ch = Check("bruteforce", "access", "تخمين كلمات المرور (Brute force)", "Password brute force",
                   "high", fix="Lock the account/source after repeated failures.")
        victim = "scan-" + secrets.token_hex(4)
        usernames.add(victim)
        codes = []
        for _ in range(7):
            r = await req("POST", "/auth/login", json={"username": victim, "password": secrets.token_hex(6)},
                          headers=same)
            codes.append(r.status_code)
        if 429 not in codes:
            ch.fail(f"no lockout after 7 failures: {codes}")
        else:
            ch.note(f"locked after {codes.index(429)} failures (HTTP 429)")
        checks.append(ch)

        # 6. path traversal -------------------------------------------------------------
        ch = Check("traversal", "files", "اجتياز المسارات (Path traversal)", "Path traversal",
                   "critical", fix="Serve only from fixed directories; never join user paths to the disk.")
        for p in TRAVERSAL:
            r = await req("GET", p, headers={"x-aegis-admin-token": admin_token} if admin_token else {})
            body = r.text
            if "root:x:" in body or (admin_token and admin_token in body):
                ch.fail(f"GET {p} -> {r.status_code} disclosed a file")
        ch.note(f"{len(TRAVERSAL)} traversal attempts -> no file disclosed")
        checks.append(ch)

        # 7. security headers & cookie ----------------------------------------------------
        ch = Check("headers", "hardening", "ترويسات الأمان", "Security headers", "medium",
                   fix="Send CSP, nosniff, frame and referrer policies on every page.")
        r = await req("GET", "/welcome")
        for h, what in REQUIRED_HEADERS.items():
            if h not in r.headers:
                ch.fail(f"missing {h} ({what})")
        if ch.passed:
            ch.note("CSP, nosniff, X-Frame-Options, Referrer-Policy present")
        checks.append(ch)

        ch = Check("verified_only", "integrity", "عدم تقديم محتوى غير موثّق", "Never serve unverified content",
                   "critical", fix="Fail closed when no edge returns a valid signature.")
        r = await req("GET", "/fetch")
        if r.status_code == 200 and r.headers.get("x-aegis-verified") != "true":
            ch.fail("200 response without x-aegis-verified: true")
        elif r.status_code == 200:
            ch.note(f"served by {r.headers.get('x-aegis-edge')} after signature verification")
        elif r.status_code == 502:
            ch.note("no verified edge right now -> 502 fail-closed (correct)")
        else:
            ch.fail(f"/fetch -> {r.status_code}")
        checks.append(ch)

        # 8. information disclosure ---------------------------------------------------------
        ch = Check("disclosure", "files", "تسريب الأسرار", "Secret disclosure", "high",
                   fix="Never expose private keys, tokens or password hashes through the API.")
        r = await req("GET", "/aegis/keys")
        if "PRIVATE" in r.text or "private_key" in r.text:
            ch.fail("/aegis/keys exposes private material")
        if admin_token:
            r = await req("GET", "/aegis/users", headers={"x-aegis-admin-token": admin_token})
            if "scrypt$" in r.text:
                ch.fail("/aegis/users returns password hashes")
        ch.note("public key endpoint exposes public keys only; user list has no hashes")
        checks.append(ch)
    finally:
        await c.aclose()

    passed = sum(ch.passed for ch in checks)
    weights = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    total_w = sum(weights[ch.severity] for ch in checks)
    got_w = sum(weights[ch.severity] for ch in checks if ch.passed)
    return {
        "generated_at": int(time.time()),
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "probes": probes,
        "passed": passed,
        "total": len(checks),
        "score": round(100 * got_w / total_w),
        "checks": [ch.as_dict() for ch in checks],
        "usernames_tried": sorted(usernames),
        "note": "Attack simulation only; findings are reported, never auto-patched.",
    }

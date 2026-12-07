"""AEGIS Origin: the only component holding the private signing key.

Every response under ``/content`` and ``/api`` - including 404s - is signed, so
an intermediary can neither alter content nor fabricate errors.
"""
from __future__ import annotations

import hmac
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field

from aegis import __version__
from aegis.core import e2e
from aegis.core.crypto import PrivateKeyring, SigningKey, b64d, b64e
from aegis.core.settings import env_int, env_str
from aegis.core.signatures import lower_headers, sign_response

from .content import INDEX_HTML, MANIFEST, PROMO_HTML, STYLES_CSS

_CHALLENGE_RE = re.compile(r"^[0-9a-f]{32}$")


@dataclass
class Asset:
    body: bytes
    content_type: str
    version: int


class PublishRequest(BaseModel):
    path: str = Field(pattern=r"^[a-zA-Z0-9_\-./]{1,128}$")
    content: str = Field(max_length=1_000_000)
    content_type: str = Field(default="text/html; charset=utf-8", max_length=100)


def default_assets() -> dict[str, Asset]:
    return {
        "index.html": Asset(INDEX_HTML.replace("{version}", "1").encode(), "text/html; charset=utf-8", 1),
        "styles.css": Asset(STYLES_CSS.encode(), "text/css; charset=utf-8", 1),
        "promo.html": Asset(PROMO_HTML.encode(), "text/html; charset=utf-8", 1),
        "data/manifest.json": Asset(json.dumps(MANIFEST, indent=2).encode(), "application/json", 1),
    }


def create_app(
    signing_key: SigningKey | None = None,
    *,
    content_ttl: int | None = None,
    dynamic_ttl: int | None = None,
    admin_token: str | None = None,
    state_dir: Path | str | None = "env",
) -> FastAPI:
    if signing_key is None:
        signing_key = PrivateKeyring(Path(env_str("AEGIS_KEY_DIR", "keys/private"))).active()
    content_ttl = content_ttl if content_ttl is not None else env_int("AEGIS_CONTENT_TTL", 300)
    dynamic_ttl = dynamic_ttl if dynamic_ttl is not None else env_int("AEGIS_DYNAMIC_TTL", 30)
    admin_token = admin_token if admin_token is not None else env_str("AEGIS_ADMIN_TOKEN", "")

    app = FastAPI(title="AEGIS Origin", version=__version__, docs_url="/__origin/docs")
    app.state.key = signing_key
    if state_dir == "env":
        state_dir = env_str("AEGIS_STATE_DIR", "") or None
    state_file = Path(state_dir) / "origin_assets.json" if state_dir else None
    app.state.assets = default_assets()
    if state_file and state_file.exists():
        # Content versions must stay monotonic across restarts, otherwise verifiers'
        # anti-rollback guards (correctly) reject the "older" release.
        for path, a in json.loads(state_file.read_text()).items():
            app.state.assets[path] = Asset(b64d(a["body"]), a["content_type"], int(a["version"]))

    def persist() -> None:
        if not state_file:
            return
        state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({p: {"body": b64e(a.body), "content_type": a.content_type, "version": a.version}
                                   for p, a in app.state.assets.items()}))
        tmp.replace(state_file)
    app.state.stats = {"signed": 0, "started": int(time.time())}

    def challenge_of(request: Request) -> str | None:
        ch = request.headers.get("x-aegis-challenge")
        if ch is None:
            return None
        if not _CHALLENGE_RE.match(ch):
            raise HTTPException(400, "malformed challenge")
        return ch

    def signed(request: Request, status: int, body: bytes, content_type: str, version: int,
               *, ttl: int, cacheable: bool, extra=()) -> Response:
        nonce = challenge_of(request)
        hdrs = sign_response(
            app.state.key,
            method=request.method,
            path=request.url.path,
            status=status,
            body=body,
            headers={"content-type": content_type, "x-aegis-version": str(version)},
            ttl=ttl,
            nonce=nonce,
            extra_components=tuple(extra),
            request_headers=lower_headers(request.headers),
        )
        hdrs["cache-control"] = "public, max-age=60" if cacheable and nonce is None else "no-store"
        hdrs["x-aegis-origin"] = "origin"
        app.state.stats["signed"] += 1
        return Response(content=body, status_code=status, headers=hdrs)

    def require_admin(token: str | None) -> None:
        if not admin_token or not token or not hmac.compare_digest(token, admin_token):
            raise HTTPException(401, "admin token required")

    # ------------------------------------------------------------------ content
    @app.get("/content/{path:path}")
    async def content(path: str, request: Request):
        asset = app.state.assets.get(path or "index.html")
        if asset is None:
            body = json.dumps({"error": "not_found", "path": path}).encode()
            return signed(request, 404, body, "application/json", 0, ttl=content_ttl, cacheable=True)
        return signed(request, 200, asset.body, asset.content_type, asset.version,
                      ttl=content_ttl, cacheable=True)

    # ------------------------------------------------------------------ dynamic
    @app.get("/api/time")
    async def api_time(request: Request):
        body = json.dumps({"server_time": time.time(), "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}).encode()
        return signed(request, 200, body, "application/json", 1, ttl=dynamic_ttl, cacheable=False)

    @app.get("/api/status")
    async def api_status(request: Request):
        body = json.dumps({"origin": "ok", "signed_responses": app.state.stats["signed"],
                           "active_kid": app.state.key.kid}).encode()
        return signed(request, 200, body, "application/json", 1, ttl=dynamic_ttl, cacheable=False)

    @app.get("/api/secure-note")
    async def secure_note(request: Request, x_aegis_client_key: str | None = Header(default=None)):
        if not x_aegis_client_key or not e2e.valid_public_key(x_aegis_client_key):
            body = json.dumps({"error": "X-AEGIS-Client-Key (X25519, base64) required"}).encode()
            return signed(request, 400, body, "application/json", 1, ttl=dynamic_ttl, cacheable=False)
        secret = json.dumps({
            "account": "LAB-0001",
            "balance": "1,250.00 JOD",
            "note": "هذا الحقل مشفّر من طرف لطرف؛ لا يراه الـ CDN ولا البوابة.",
        }, ensure_ascii=False).encode()
        envelope = e2e.encrypt_for(x_aegis_client_key, secret, aad=request.url.path.encode())
        body = json.dumps({"public": {"title": "Secure note"}, "sensitive": envelope}).encode()
        return signed(request, 200, body, "application/json", 1, ttl=dynamic_ttl, cacheable=False,
                      extra=('"x-aegis-client-key";req',))

    # ------------------------------------------------------------------ admin
    @app.post("/__origin/publish")
    async def publish(req: PublishRequest, x_aegis_admin_token: str | None = Header(default=None)):
        require_admin(x_aegis_admin_token)
        if ".." in req.path:
            raise HTTPException(400, "bad path")
        current = app.state.assets.get(req.path)
        version = (current.version + 1) if current else 1
        content = req.content.replace("{version}", str(version))
        app.state.assets[req.path] = Asset(content.encode(), req.content_type, version)
        persist()
        return {"path": req.path, "version": version}

    @app.post("/__origin/publish-next")
    async def publish_next(x_aegis_admin_token: str | None = Header(default=None)):
        """Lab helper: bump index.html to a new release."""
        require_admin(x_aegis_admin_token)
        cur = app.state.assets["index.html"]
        v = cur.version + 1
        app.state.assets["index.html"] = Asset(INDEX_HTML.replace("{version}", str(v)).encode(),
                                               cur.content_type, v)
        persist()
        return {"path": "index.html", "version": v}

    @app.get("/__origin/catalog")
    async def catalog(x_aegis_admin_token: str | None = Header(default=None)):
        require_admin(x_aegis_admin_token)
        return {p: {"version": a.version, "bytes": len(a.body), "type": a.content_type}
                for p, a in app.state.assets.items()}

    @app.get("/.well-known/aegis-keys")
    async def well_known():
        # Informational only: verifiers must use a pinned trust store, never TOFU from here.
        return {"keys": [{"kid": app.state.key.kid, "alg": "ed25519", "public_key": app.state.key.public_b64}]}

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok", "kid": app.state.key.kid}

    return app


def app_factory() -> FastAPI:  # uvicorn --factory entry point
    return create_app()

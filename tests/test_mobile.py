"""AEGIS Responder (mobile) API: QR pairing, device-bound signatures, revocation, emergency lockdown."""
import base64
import json
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from aegis.platform.deps import device_signing_string


class Phone:
    """What the mobile app does: a P-256 key pair + bearer token, signing every write."""

    def __init__(self, client):
        self.c = client
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.token = ""

    @property
    def pub(self) -> str:
        der = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(der).decode()

    def sig(self, method: str, path: str, body: bytes, ts: int | None = None, key=None) -> str:
        ts = ts or int(time.time())
        der = (key or self.key).sign(device_signing_string(method, path, str(ts), body), ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der)
        return f"t={ts};sig=" + base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()

    def h(self) -> dict:
        return {"authorization": f"Bearer {self.token}"}

    async def get(self, path: str):
        return await self.c.get(path, headers=self.h())

    async def post(self, path: str, data: dict, **kw):
        body = json.dumps(data).encode()
        headers = {**self.h(), "content-type": "application/json",
                   "x-aegis-device-sig": self.sig("POST", path.split("?")[0], body, **kw)}
        return await self.c.post(path, content=body, headers=headers)


async def pair(L, admin) -> Phone:
    start = (await admin.post("/api/mobile/pair/start")).json()
    assert start["qr"].startswith("aegis://pair?u=") and len(start["code"]) == 14
    phone = Phone(L.client(1, ip="198.18.0.5"))
    r = await phone.c.post("/api/mobile/pair/complete",
                           json={"code": start["code"], "name": "Pixel 9", "platform": "android", "public_key": phone.pub})
    assert r.status_code == 200, r.text
    phone.token = r.json()["token"]
    assert phone.token.startswith("aegm_") and r.json()["role"] == "superadmin"
    # the code is single-use
    again = await phone.c.post("/api/mobile/pair/complete", json={"code": start["code"], "public_key": phone.pub})
    assert again.status_code == 401
    return phone


async def test_pairing_and_summary_on_any_gateway(L, admin):
    phone = await pair(L, admin)
    s = (await phone.get("/api/mobile/summary")).json()
    assert s["user"] == "admin" and "score" in s and "pending" in s and s["lockdown"]["on"] is False
    assert s["cluster"]
    # the token works on every gateway (shared database)
    other = L.client(2)
    r = await other.get("/api/mobile/feed", headers=phone.h())
    assert r.status_code == 200 and "events" in r.json()
    devs = (await admin.get("/api/mobile/devices")).json()["devices"]
    assert devs[0]["name"] == "Pixel 9" and not devs[0]["revoked"]
    await phone.c.aclose()
    await other.aclose()


async def test_writes_need_a_valid_device_signature(L, admin):
    phone = await pair(L, admin)
    block = {"cidr": "203.0.113.200", "reason": "from phone", "minutes": 10}
    # stolen token without the device key: refused
    r = await phone.c.post("/api/waf/blocks", json=block, headers=phone.h())
    assert r.status_code == 401 and "signature" in r.text
    # signed by a different key: refused
    other_key = ec.generate_private_key(ec.SECP256R1())
    assert (await phone.post("/api/waf/blocks", block, key=other_key)).status_code == 401
    # replayed / old signature: refused
    assert (await phone.post("/api/waf/blocks", block, ts=int(time.time()) - 600)).status_code == 401
    # signature over a different body: refused
    body = json.dumps(block).encode()
    hdr = {**phone.h(), "content-type": "application/json",
           "x-aegis-device-sig": phone.sig("POST", "/api/waf/blocks", b'{"cidr":"10.0.0.1"}')}
    assert (await phone.c.post("/api/waf/blocks", content=body, headers=hdr)).status_code == 401
    # properly signed: accepted
    assert (await phone.post("/api/waf/blocks", block)).status_code == 200
    blocks = (await admin.get("/api/waf")).json()["blocks"]
    assert any(b["cidr"] == "203.0.113.200/32" for b in blocks)
    await phone.c.aclose()


async def test_revoked_device_is_locked_out(L, admin):
    phone = await pair(L, admin)
    did = (await admin.get("/api/mobile/devices")).json()["devices"][0]["id"]
    assert (await admin.delete(f"/api/mobile/devices/{did}")).status_code == 200
    assert (await phone.get("/api/mobile/summary")).status_code == 401
    await phone.c.aclose()


async def test_pairing_rejects_bad_codes_and_keys(L, admin):
    c = L.client(0, ip="198.18.0.9")
    good_pub = Phone(c).pub
    assert (await c.post("/api/mobile/pair/complete", json={"code": "AAAA-BBBB-CCCC",
                                                            "public_key": good_pub})).status_code == 401
    start = (await admin.post("/api/mobile/pair/start")).json()
    rsa_like = base64.b64encode(b"x" * 80).decode()
    assert (await c.post("/api/mobile/pair/complete", json={"code": start["code"],
                                                            "public_key": rsa_like})).status_code == 400
    # a device cannot mint new pairing codes
    phone = await pair(L, admin)
    assert (await phone.post("/api/mobile/pair/start", {})).status_code == 403
    await c.aclose()
    await phone.c.aclose()


async def test_emergency_lockdown_from_phone(L, admin):
    phone = await pair(L, admin)
    apps = (await admin.get("/api/apps")).json()["apps"]
    before = {a["id"]: a["waf_mode"] for a in apps}
    r = (await phone.post("/api/mobile/lockdown", {"on": True})).json()
    assert r["on"] and r["changed"]
    assert all(a["waf_mode"] == "block" for a in (await admin.get("/api/apps")).json()["apps"])
    ev = (await admin.get("/api/events?kind=waf&limit=5")).json()["events"]
    assert any("EMERGENCY LOCKDOWN ENABLED from mobile" in e["message"] and e["severity"] == "critical" for e in ev)
    r = (await phone.post("/api/mobile/lockdown", {"on": False})).json()
    assert not r["on"]
    after = {a["id"]: a["waf_mode"] for a in (await admin.get("/api/apps")).json()["apps"]}
    assert after == before  # previous modes restored
    await phone.c.aclose()


async def test_cors_preflight_for_the_mobile_app(L):
    c = L.client(0)
    r = await c.options("/api/mobile/summary", headers={
        "origin": "https://localhost", "access-control-request-method": "GET",
        "access-control-request-headers": "authorization"})
    assert r.headers.get("access-control-allow-origin") == "https://localhost"
    r = await c.options("/api/mobile/summary", headers={
        "origin": "https://evil.example", "access-control-request-method": "GET"})
    assert r.headers.get("access-control-allow-origin") is None
    await c.aclose()

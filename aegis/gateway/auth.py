"""Authentication for the AEGIS console.

* Passwords: scrypt (N=2^14, r=8, p=1, 16-byte salt), constant-time compare.
* Users file: JSON, written atomically with mode 0600. Roles: ``admin`` (full
  control) and ``viewer`` (read-only dashboards).
* Sessions: 256-bit random tokens in an HttpOnly, SameSite=Strict cookie,
  server-side store with idle and absolute expiry; logout revokes immediately.
* Brute force: per-IP and per-username lockout after repeated failures.
* Automation (scripts, CI): ``X-AEGIS-Admin-Token`` header with the lab token.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path

ROLES = ("admin", "viewer")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")
MIN_PASSWORD = 8
COOKIE = "aegis_session"

_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return "scrypt$16384$8$1$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, n, r, p, salt_b64, dk_b64 = encoded.split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt_b64),
                            n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except (ValueError, TypeError):
        return False


def password_problem(password: str) -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"password must be at least {MIN_PASSWORD} characters"
    if len(password) > 128:
        return "password too long"
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3:
        return "use at least 3 of: lowercase, uppercase, digits, symbols"
    return None


# A fixed dummy hash so unknown usernames take the same time as wrong passwords.
_DUMMY_HASH = hash_password("dummy-password-for-timing", b"\x00" * 16)


class UserStore:
    def __init__(self, path: Path | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self.users: dict[str, dict] = {}
        if self.path and self.path.exists():
            self.users = json.loads(self.path.read_text()).get("users", {})

    def _save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"users": self.users}, fh, indent=2)
        tmp.replace(self.path)

    def add(self, username: str, password: str, role: str = "viewer", *, check_strength: bool = True,
            display_name: str = "") -> None:
        if not USERNAME_RE.match(username):
            raise ValueError("username: 3-32 chars, letters, digits, . _ -")
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        if check_strength and (msg := password_problem(password)):
            raise ValueError(msg)
        with self._lock:
            if username in self.users:
                raise ValueError("user already exists")
            self.users[username] = {"password": hash_password(password), "role": role,
                                    "display_name": display_name or username,
                                    "created": int(time.time()), "last_login": None}
            self._save()

    def set_password(self, username: str, password: str, *, check_strength: bool = True) -> None:
        if check_strength and (msg := password_problem(password)):
            raise ValueError(msg)
        with self._lock:
            if username not in self.users:
                raise KeyError(username)
            self.users[username]["password"] = hash_password(password)
            self._save()

    def delete(self, username: str) -> None:
        with self._lock:
            if username not in self.users:
                raise KeyError(username)
            admins = [u for u, d in self.users.items() if d["role"] == "admin"]
            if self.users[username]["role"] == "admin" and len(admins) == 1:
                raise ValueError("cannot delete the last admin")
            del self.users[username]
            self._save()

    def authenticate(self, username: str, password: str) -> dict | None:
        user = self.users.get(username)
        ok = verify_password(password, user["password"] if user else _DUMMY_HASH)
        if not (user and ok):
            return None
        with self._lock:
            user["last_login"] = int(time.time())
            self._save()
        return {"username": username, "role": user["role"], "display_name": user.get("display_name", username)}

    def public(self) -> list[dict]:
        return [{"username": u, "role": d["role"], "display_name": d.get("display_name", u),
                 "created": d.get("created"), "last_login": d.get("last_login")}
                for u, d in sorted(self.users.items())]

    def ensure_admin(self, password_file: Path | None) -> str | None:
        """Create ``admin`` with a random password on first start; return it."""
        if self.users:
            return None
        password = "Aegis-" + secrets.token_urlsafe(9)
        self.add("admin", password, "admin", check_strength=False, display_name="Administrator")
        if password_file:
            password_file.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(password_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(f"username: admin\npassword: {password}\n")
        return password


@dataclass
class Session:
    token: str
    username: str
    role: str
    display_name: str
    created: float
    last_seen: float
    ip: str


class SessionManager:
    def __init__(self, idle_timeout: float = 3600, absolute_timeout: float = 12 * 3600):
        self.idle = idle_timeout
        self.absolute = absolute_timeout
        self._sessions: dict[str, Session] = {}

    def create(self, user: dict, ip: str) -> Session:
        now = time.time()
        s = Session(secrets.token_urlsafe(32), user["username"], user["role"], user["display_name"], now, now, ip)
        self._sessions[s.token] = s
        return s

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        s = self._sessions.get(token)
        if not s:
            return None
        now = time.time()
        if now - s.last_seen > self.idle or now - s.created > self.absolute:
            self._sessions.pop(token, None)
            return None
        s.last_seen = now
        return s

    def destroy(self, token: str | None) -> None:
        if token:
            self._sessions.pop(token, None)

    def destroy_user(self, username: str) -> None:
        for t in [t for t, s in self._sessions.items() if s.username == username]:
            self._sessions.pop(t, None)

    def active(self) -> list[dict]:
        now = time.time()
        return [{"username": s.username, "role": s.role, "ip": s.ip, "since": int(s.created)}
                for s in self._sessions.values() if now - s.last_seen <= self.idle]


class LoginLimiter:
    """Lock a key for ``lockout`` seconds after too many failures in ``window``.

    Keys starting with ``ip:`` get a higher threshold (``ip_max_failures``) so that
    one person guessing on a shared NAT/Docker address does not lock out everyone
    else, while a password-spraying source is still stopped.
    """

    def __init__(self, max_failures: int = 5, window: float = 300, lockout: float = 300,
                 ip_max_failures: int = 20):
        self.max, self.window, self.lockout = max_failures, window, lockout
        self.ip_max = ip_max_failures
        self._fails: dict[str, list[float]] = {}
        self._locked: dict[str, float] = {}

    def locked_for(self, *keys: str) -> float:
        now = time.time()
        return max([max(0.0, self._locked.get(k, 0) - now) for k in keys] or [0.0])

    def failure(self, *keys: str) -> None:
        now = time.time()
        for k in keys:
            hits = [t for t in self._fails.get(k, []) if now - t < self.window] + [now]
            self._fails[k] = hits
            if len(hits) >= (self.ip_max if k.startswith("ip:") else self.max):
                self._locked[k] = now + self.lockout
                self._fails[k] = []

    def forget(self, *needles: str) -> None:
        """Drop the records of exactly these keys (used after a self-scan)."""
        for store in (self._fails, self._locked):
            for k in needles:
                store.pop(k, None)

    def success(self, *keys: str) -> None:
        for k in keys:
            if k.startswith("ip:"):
                continue  # a valid login must not wipe a spraying source's record
            self._fails.pop(k, None)
            self._locked.pop(k, None)

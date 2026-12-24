"""Relational model of the AEGIS platform (PostgreSQL in production, SQLite in tests).

Multi-tenant: every business object belongs to an ``Organization``. A user is
either a platform ``superadmin`` (org_id NULL, sees every tenant) or a member of
exactly one organization with a role (org_admin / analyst / viewer).
"""
from __future__ import annotations

import time

from sqlalchemy import JSON, Boolean, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def now() -> float:
    return time.time()


class Base(DeclarativeBase):
    pass


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    slug: Mapped[str] = mapped_column(String(40), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    sector: Mapped[str] = mapped_column(String(40), default="enterprise")
    country: Mapped[str] = mapped_column(String(60), default="")
    tier: Mapped[str] = mapped_column(String(20), default="enterprise")
    waf_mode: Mapped[str] = mapped_column(String(10), default="block")  # block | monitor
    color: Mapped[str] = mapped_column(String(10), default="#22d3ee")
    created_at: Mapped[float] = mapped_column(Float, default=now)


class Network(Base):
    __tablename__ = "networks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    cidr: Mapped[str] = mapped_column(String(50))
    kind: Mapped[str] = mapped_column(String(20), default="lan")  # lan dmz wan cloud ot vpn guest
    site: Mapped[str] = mapped_column(String(80), default="")
    trust_level: Mapped[int] = mapped_column(Integer, default=1)  # 0 untrusted .. 3 restricted core
    created_at: Mapped[float] = mapped_column(Float, default=now)


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    network_id: Mapped[int | None] = mapped_column(ForeignKey("networks.id", ondelete="SET NULL"), nullable=True)
    name: Mapped[str] = mapped_column(String(80))
    host: Mapped[str] = mapped_column(String(120))  # hostname or IP that the scanner may probe
    kind: Mapped[str] = mapped_column(String(20), default="server")
    os: Mapped[str] = mapped_column(String(60), default="")
    criticality: Mapped[int] = mapped_column(Integer, default=3)  # 1..5
    risk: Mapped[float] = mapped_column(Float, default=0.0)  # 0..100, recomputed after scans
    open_ports: Mapped[list] = mapped_column(JSON, default=list)
    last_scan: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=now)


class ProtectedApp(Base):
    """A web application published through the gateway cluster at /p/<org>/<slug>/."""
    __tablename__ = "apps"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    slug: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(120))
    upstream: Mapped[str] = mapped_column(String(300))
    waf_mode: Mapped[str] = mapped_column(String(10), default="inherit")  # inherit | block | monitor
    harden_headers: Mapped[bool] = mapped_column(Boolean, default=False)
    rate_limit: Mapped[int] = mapped_column(Integer, default=120)  # requests / minute / IP / gateway
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[float] = mapped_column(Float, default=now)
    __table_args__ = (Index("ux_app_org_slug", "org_id", "slug", unique=True),)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(40), unique=True)
    display_name: Mapped[str] = mapped_column(String(120), default="")
    password_hash: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(20), default="viewer")
    org_id: Mapped[int | None] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True)
    totp_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[float] = mapped_column(Float, default=now)
    last_login: Mapped[float | None] = mapped_column(Float, nullable=True)


class Session(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[float] = mapped_column(Float, default=now)
    seen_at: Mapped[float] = mapped_column(Float, default=now)
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(200), default="")


class WebAuthnCredential(Base):
    """A registered FIDO2 / passkey authenticator bound to a user. The private key never
    leaves the authenticator; we store only the credential id and its public key and verify
    a fresh signature over a server challenge on every login (phishing-resistant auth)."""
    __tablename__ = "webauthn_credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    credential_id: Mapped[str] = mapped_column(String(400), unique=True)   # base64url
    public_key: Mapped[str] = mapped_column(String(600))                   # base64url (COSE)
    sign_count: Mapped[int] = mapped_column(Integer, default=0)
    transports: Mapped[str] = mapped_column(String(120), default="")
    name: Mapped[str] = mapped_column(String(80), default="passkey")
    created_at: Mapped[float] = mapped_column(Float, default=now)
    last_used: Mapped[float | None] = mapped_column(Float, nullable=True)


class WebAuthnChallenge(Base):
    """Short-lived server challenge for a registration or authentication ceremony,
    kept in the shared DB so the begin/complete pair can land on different gateways."""
    __tablename__ = "webauthn_challenges"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    challenge: Mapped[str] = mapped_column(String(255))   # base64url
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    kind: Mapped[str] = mapped_column(String(12))         # register | login
    expires_at: Mapped[float] = mapped_column(Float, default=now)


class MobileDevice(Base):
    """A paired AEGIS Responder phone: bearer token (hashed) + its P-256 public key.
    Every state-changing request from the phone must also carry an ECDSA signature made
    with the non-extractable private key that never leaves the device (proof of possession)."""
    __tablename__ = "mobile_devices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80), default="phone")
    platform: Mapped[str] = mapped_column(String(20), default="android")
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    public_key: Mapped[str] = mapped_column(Text, default="")  # SPKI, base64
    created_at: Mapped[float] = mapped_column(Float, default=now)
    last_seen: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_ip: Mapped[str] = mapped_column(String(64), default="")
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class PairingCode(Base):
    __tablename__ = "pairing_codes"
    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    expires_at: Mapped[float] = mapped_column(Float)
    used: Mapped[bool] = mapped_column(Boolean, default=False)


class LoginGuard(Base):
    """Brute-force counters, shared by every gateway node."""
    __tablename__ = "login_guard"
    key: Mapped[str] = mapped_column(String(120), primary_key=True)
    fails: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[float] = mapped_column(Float, default=0.0)
    updated_at: Mapped[float] = mapped_column(Float, default=now)


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[float] = mapped_column(Float, default=now, index=True)
    org_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(30), index=True)
    severity: Mapped[str] = mapped_column(String(10), default="info")
    gateway: Mapped[str] = mapped_column(String(40), default="")
    source_ip: Mapped[str] = mapped_column(String(64), default="")
    app: Mapped[str] = mapped_column(String(80), default="")
    path: Mapped[str] = mapped_column(String(300), default="")
    rule: Mapped[str] = mapped_column(String(80), default="")
    attack: Mapped[str] = mapped_column(String(20), default="")  # MITRE ATT&CK technique id
    message: Mapped[str] = mapped_column(Text, default="")
    data: Mapped[dict] = mapped_column(JSON, default=dict)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    key: Mapped[str] = mapped_column(String(120), index=True)  # dedupe key, e.g. "bruteforce:1.2.3.4"
    kind: Mapped[str] = mapped_column(String(30))
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(10), default="medium")
    status: Mapped[str] = mapped_column(String(15), default="open")  # open contained resolved
    attack: Mapped[str] = mapped_column(String(20), default="")
    opened_at: Mapped[float] = mapped_column(Float, default=now)
    updated_at: Mapped[float] = mapped_column(Float, default=now)
    closed_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    timeline: Mapped[list] = mapped_column(JSON, default=list)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(Integer, index=True)
    target_type: Mapped[str] = mapped_column(String(10))  # app | asset
    target_id: Mapped[int] = mapped_column(Integer)
    target_label: Mapped[str] = mapped_column(String(200))
    route: Mapped[str] = mapped_column(String(10), default="gateway")  # gateway | direct
    status: Mapped[str] = mapped_column(String(12), default="queued")  # queued running done failed
    started_at: Mapped[float] = mapped_column(Float, default=now)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    probes: Mapped[int] = mapped_column(Integer, default=0)
    requested_by: Mapped[str] = mapped_column(String(60), default="")
    lines: Mapped[list] = mapped_column(JSON, default=list)  # terminal transcript
    summary: Mapped[dict] = mapped_column(JSON, default=dict)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(Integer, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    target_type: Mapped[str] = mapped_column(String(10))
    target_id: Mapped[int] = mapped_column(Integer)
    check: Mapped[str] = mapped_column(String(30))
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(10))
    cvss: Mapped[float] = mapped_column(Float, default=0.0)
    cwe: Mapped[str] = mapped_column(String(20), default="")
    attack: Mapped[str] = mapped_column(String(20), default="")
    endpoint: Mapped[str] = mapped_column(String(300), default="")
    param: Mapped[str] = mapped_column(String(80), default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    fix: Mapped[str] = mapped_column(Text, default="")  # permanent code/config fix advice
    status: Mapped[str] = mapped_column(String(12), default="open")  # open patched fixed accepted
    patch_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=now)


class VirtualPatch(Base):
    """A WAF rule created to shield one finding until the code is fixed."""
    __tablename__ = "virtual_patches"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(Integer, index=True)
    app_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    finding_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    kind: Mapped[str] = mapped_column(String(20))  # sqli xss traversal cmdi path_block redirect creds
    path: Mapped[str] = mapped_column(String(300), default="")
    param: Mapped[str] = mapped_column(String(80), default="")
    description: Mapped[str] = mapped_column(String(300), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    hits: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(60), default="")
    created_at: Mapped[float] = mapped_column(Float, default=now)


class FirewallRule(Base):
    """Zero-trust micro-segmentation policy for an organization's networks (exported as nftables)."""
    __tablename__ = "firewall_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(Integer, index=True)
    network_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    action: Mapped[str] = mapped_column(String(8), default="drop")  # drop | accept
    proto: Mapped[str] = mapped_column(String(5), default="tcp")
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    src: Mapped[str] = mapped_column(String(60), default="any")
    dst: Mapped[str] = mapped_column(String(120), default="any")
    reason: Mapped[str] = mapped_column(String(300), default="")
    finding_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_by: Mapped[str] = mapped_column(String(60), default="")
    created_at: Mapped[float] = mapped_column(Float, default=now)


class IpBlock(Base):
    __tablename__ = "ip_blocks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # NULL = every tenant
    cidr: Mapped[str] = mapped_column(String(60))
    reason: Mapped[str] = mapped_column(String(300), default="")
    expires_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_by: Mapped[str] = mapped_column(String(60), default="")
    created_at: Mapped[float] = mapped_column(Float, default=now)
    hits: Mapped[int] = mapped_column(Integer, default=0)


class GatewayNode(Base):
    __tablename__ = "gateway_nodes"
    name: Mapped[str] = mapped_column(String(40), primary_key=True)
    url: Mapped[str] = mapped_column(String(200), default="")
    zone: Mapped[str] = mapped_column(String(40), default="")
    priority: Mapped[int] = mapped_column(Integer, default=99)  # 1 = active, 2 = first standby, ...
    version: Mapped[str] = mapped_column(String(20), default="")
    started_at: Mapped[float] = mapped_column(Float, default=now)
    heartbeat_at: Mapped[float] = mapped_column(Float, default=now)
    chaos: Mapped[bool] = mapped_column(Boolean, default=False)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)


class Lease(Base):
    """Leader election: one row per lease; the holder renews it before it expires."""
    __tablename__ = "leases"
    name: Mapped[str] = mapped_column(String(40), primary_key=True)
    holder: Mapped[str] = mapped_column(String(40))
    priority: Mapped[int] = mapped_column(Integer, default=99)  # holder's priority (1 = primary)
    expires_at: Mapped[float] = mapped_column(Float)
    term: Mapped[int] = mapped_column(Integer, default=1)  # fencing token: +1 on every change of leader


class Traffic(Base):
    """Per-node traffic counters flushed every few seconds (for charts)."""
    __tablename__ = "traffic"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    gateway: Mapped[str] = mapped_column(String(40))
    org_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    requests: Mapped[int] = mapped_column(Integer, default=0)
    blocked: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)


class LogEntry(Base):
    """RFC 9162-style transparency log, shared by all gateways (append-only)."""
    __tablename__ = "translog"
    idx: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    ts: Mapped[float] = mapped_column(Float, default=now)
    entry: Mapped[str] = mapped_column(Text)  # canonical JSON
    leaf: Mapped[str] = mapped_column(String(64))  # hex leaf hash


class Checkpoint(Base):
    __tablename__ = "checkpoints"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    size: Mapped[int] = mapped_column(Integer)
    root: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(200))
    kid: Mapped[str] = mapped_column(String(60))
    ts: Mapped[float] = mapped_column(Float, default=now)


class AgentAction(Base):
    __tablename__ = "agent_actions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[float] = mapped_column(Float, default=now, index=True)
    org_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tool: Mapped[str] = mapped_column(String(40))
    args: Mapped[dict] = mapped_column(JSON, default=dict)
    risk: Mapped[str] = mapped_column(String(6))
    status: Mapped[str] = mapped_column(String(12))  # done error pending approved rejected
    actor: Mapped[str] = mapped_column(String(60))
    reason: Mapped[str] = mapped_column(String(300), default="")
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    decided_by: Mapped[str] = mapped_column(String(60), default="")


class ChatMessage(Base):
    __tablename__ = "chat_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer, index=True)
    ts: Mapped[float] = mapped_column(Float, default=now)
    role: Mapped[str] = mapped_column(String(10))
    text: Mapped[str] = mapped_column(Text)
    actions: Mapped[list] = mapped_column(JSON, default=list)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)


class ApiKey(Base):
    """A machine-to-machine service account credential: a hashed, scoped,
    revocable API key distinct from an interactive user session."""
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)  # None = platform-wide
    name: Mapped[str] = mapped_column(String(120))
    prefix: Mapped[str] = mapped_column(String(16), index=True)      # public identifier
    token_hash: Mapped[str] = mapped_column(String(64), index=True)  # sha256 of the secret
    role: Mapped[str] = mapped_column(String(15), default="analyst")
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    created_by: Mapped[str] = mapped_column(String(60), default="")
    created_at: Mapped[float] = mapped_column(Float, default=now)
    last_used_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    expires_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)

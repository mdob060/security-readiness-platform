"""HTTP response signing and verification, modelled on RFC 9421.

The origin emits three headers on every response it produces::

    Content-Digest:   sha-256=:<base64>:                     (RFC 9530)
    Signature-Input:  aegis=("@status" "content-digest" ...);created=..;expires=..;
                      nonce="..";keyid="..";alg="ed25519";tag="aegis-v1"
    Signature:        aegis=:<base64 ed25519 signature>:

RFC 9421 does not cover the message body by itself, so - exactly as the RFC
recommends - the body is bound through ``content-digest``, which is a covered
component. The request method/path (``;req`` components) bind the response to
the request it answers, which defeats "serve a different valid object" attacks,
and the optional ``nonce`` binds it to one specific client challenge, which
defeats replay of dynamic responses.

This is a focused, self-contained implementation of the subset AEGIS needs, not
a general RFC 9421 library (no structured-field dictionaries, no multiple
signatures, only Ed25519).
"""
from __future__ import annotations

import base64
import re
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass, field

from .crypto import (
    RevokedKeyError,
    SigningKey,
    TrustStore,
    UnknownKeyError,
    b64d,
    b64e,
    content_digest,
    verify_content_digest,
    verify_ed25519,
)

LABEL = "aegis"
TAG = "aegis-v1"
ALG = "ed25519"

# Components every AEGIS response must cover.
REQUIRED_COMPONENTS: tuple[str, ...] = (
    '"@status"',
    '"content-digest"',
    '"content-type"',
    '"x-aegis-version"',
    '"@method";req',
    '"@path";req',
)

# Headers that are part of the signed envelope and must be forwarded untouched.
ENVELOPE_HEADERS = ("content-digest", "signature", "signature-input", "x-aegis-version", "content-type")


class VerificationError(Exception):
    """Raised when a response must not be shown to the user."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass
class SignatureParams:
    components: list[str]
    created: int
    expires: int | None = None
    nonce: str | None = None
    keyid: str = ""
    alg: str = ALG
    tag: str = TAG

    def serialize(self) -> str:
        inner = " ".join(self.components)
        out = f"({inner});created={self.created}"
        if self.expires is not None:
            out += f";expires={self.expires}"
        if self.nonce is not None:
            out += f';nonce="{self.nonce}"'
        out += f';keyid="{self.keyid}";alg="{self.alg}";tag="{self.tag}"'
        return out


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
_COMPONENT_RE = re.compile(r'"([a-z0-9@\-_.]+)"((?:;[a-z]+)*)')
_PARAM_RE = re.compile(r';([a-z]+)=(?:"([^"\\]*)"|(-?\d+))')
_SAFE_STR = re.compile(r"^[A-Za-z0-9._:\-]{0,128}$")


def _split_label(value: str) -> tuple[str, str]:
    if "=" not in value:
        raise VerificationError("malformed_signature", "missing label")
    label, rest = value.split("=", 1)
    return label.strip(), rest.strip()


def parse_signature_input(value: str, expected_label: str = LABEL) -> SignatureParams:
    label, rest = _split_label(value)
    if label != expected_label:
        raise VerificationError("malformed_signature", f"unexpected label {label!r}")
    if not rest.startswith("(") or ")" not in rest:
        raise VerificationError("malformed_signature", "inner list expected")
    inner, params = rest[1:].split(")", 1)
    components: list[str] = []
    pos = 0
    inner = inner.strip()
    while pos < len(inner):
        m = _COMPONENT_RE.match(inner, pos)
        if not m:
            raise VerificationError("malformed_signature", "bad component list")
        comp = f'"{m.group(1)}"' + (m.group(2) or "")
        if comp in components:
            raise VerificationError("malformed_signature", "duplicate component")
        components.append(comp)
        pos = m.end()
        while pos < len(inner) and inner[pos] == " ":
            pos += 1
    parsed: dict[str, str | int] = {}
    consumed = 0
    for m in _PARAM_RE.finditer(params):
        if m.start() != consumed:
            raise VerificationError("malformed_signature", "bad parameters")
        name = m.group(1)
        if name in parsed:
            raise VerificationError("malformed_signature", f"duplicate param {name}")
        parsed[name] = m.group(2) if m.group(2) is not None else int(m.group(3))
        consumed = m.end()
    if consumed != len(params):
        raise VerificationError("malformed_signature", "trailing garbage in parameters")
    try:
        sp = SignatureParams(
            components=components,
            created=int(parsed["created"]),
            expires=int(parsed["expires"]) if "expires" in parsed else None,
            nonce=str(parsed["nonce"]) if "nonce" in parsed else None,
            keyid=str(parsed["keyid"]),
            alg=str(parsed.get("alg", "")),
            tag=str(parsed.get("tag", "")),
        )
    except (KeyError, ValueError) as exc:
        raise VerificationError("malformed_signature", f"missing parameter {exc}") from None
    for s in (sp.keyid, sp.nonce or "", sp.tag):
        if not _SAFE_STR.match(s):
            raise VerificationError("malformed_signature", "unsafe parameter value")
    return sp


def parse_signature(value: str, expected_label: str = LABEL) -> bytes:
    label, rest = _split_label(value)
    if label != expected_label or not (rest.startswith(":") and rest.endswith(":")):
        raise VerificationError("malformed_signature", "bad Signature header")
    try:
        sig = b64d(rest[1:-1])
    except (ValueError, base64.binascii.Error):
        raise VerificationError("malformed_signature", "bad base64") from None
    if len(sig) != 64:
        raise VerificationError("malformed_signature", "bad signature length")
    return sig


# --------------------------------------------------------------------------- #
# Signature base
# --------------------------------------------------------------------------- #
def _component_value(
    comp: str,
    *,
    status: int,
    method: str,
    path: str,
    headers: Mapping[str, str],
    request_headers: Mapping[str, str],
) -> str:
    m = _COMPONENT_RE.fullmatch(comp)
    if not m:
        raise VerificationError("malformed_signature", f"bad component {comp}")
    name, flags = m.group(1), m.group(2) or ""
    is_req = ";req" in flags
    if name == "@status":
        if is_req:
            raise VerificationError("malformed_signature", "@status cannot be ;req")
        return str(int(status))
    if name == "@method":
        return method.upper()
    if name == "@path":
        return path
    source = request_headers if is_req else headers
    if name not in source:
        raise VerificationError("missing_component", f"{comp} not present")
    return " ".join(str(source[name]).split())  # obs-fold / whitespace normalisation


def signature_base(
    params: SignatureParams,
    *,
    status: int,
    method: str,
    path: str,
    headers: Mapping[str, str],
    request_headers: Mapping[str, str] | None = None,
) -> bytes:
    request_headers = request_headers or {}
    lines = []
    for comp in params.components:
        value = _component_value(
            comp, status=status, method=method, path=path,
            headers=headers, request_headers=request_headers,
        )
        if "\n" in value or "\r" in value:
            raise VerificationError("malformed_signature", "newline in component")
        lines.append(f"{comp}: {value}")
    lines.append(f'"@signature-params": {params.serialize()}')
    return "\n".join(lines).encode("utf-8")


# --------------------------------------------------------------------------- #
# Signing (origin)
# --------------------------------------------------------------------------- #
def sign_response(
    key: SigningKey,
    *,
    method: str,
    path: str,
    status: int,
    body: bytes,
    headers: dict[str, str],
    ttl: int = 300,
    nonce: str | None = None,
    extra_components: tuple[str, ...] = (),
    request_headers: Mapping[str, str] | None = None,
    now: int | None = None,
) -> dict[str, str]:
    """Return headers (lower-case) to attach to the response.

    ``headers`` must already contain ``content-type`` and ``x-aegis-version``.
    """
    now = int(time.time()) if now is None else now
    out = {k.lower(): v for k, v in headers.items()}
    out["content-digest"] = content_digest(body)
    params = SignatureParams(
        components=list(REQUIRED_COMPONENTS) + list(extra_components),
        created=now,
        expires=now + ttl,
        nonce=nonce,
        keyid=key.kid,
    )
    base = signature_base(
        params, status=status, method=method, path=path,
        headers=out, request_headers=request_headers,
    )
    out["signature-input"] = f"{LABEL}={params.serialize()}"
    out["signature"] = f"{LABEL}=:{b64e(key.sign(base))}:"
    return out


def new_nonce() -> str:
    return secrets.token_hex(16)


# --------------------------------------------------------------------------- #
# Verification (gateway / monitor / browser mirror this logic)
# --------------------------------------------------------------------------- #
@dataclass
class VerificationPolicy:
    required_components: tuple[str, ...] = REQUIRED_COMPONENTS
    max_clock_skew: int = 30
    max_ttl: int = 3600
    expected_nonce: str | None = None
    require_nonce: bool = False


@dataclass
class VerificationResult:
    kid: str
    created: int
    expires: int | None
    nonce: str | None
    version: int
    components: list[str] = field(default_factory=list)


def lower_headers(headers) -> dict[str, str]:
    out: dict[str, str] = {}
    items = headers.multi_items() if hasattr(headers, "multi_items") else headers.items()
    for k, v in items:
        k = k.lower()
        out[k] = f"{out[k]}, {v}" if k in out else v
    return out


def verify_response(
    trust: TrustStore,
    *,
    method: str,
    path: str,
    status: int,
    headers: Mapping[str, str],
    body: bytes,
    policy: VerificationPolicy | None = None,
    request_headers: Mapping[str, str] | None = None,
    now: int | None = None,
) -> VerificationResult:
    policy = policy or VerificationPolicy()
    now = int(time.time()) if now is None else now
    h = {k.lower(): v for k, v in headers.items()}

    sig_input = h.get("signature-input")
    sig_value = h.get("signature")
    if not sig_input or not sig_value:
        raise VerificationError("missing_signature", "Signature / Signature-Input absent")
    if "content-digest" not in h:
        raise VerificationError("missing_digest", "Content-Digest absent")

    # 1. Body integrity: cheap check first.
    if not verify_content_digest(h["content-digest"], body):
        raise VerificationError("digest_mismatch", "body does not match Content-Digest")

    # 2. Parse & policy checks on parameters.
    params = parse_signature_input(sig_input)
    signature = parse_signature(sig_value)
    if params.alg != ALG:
        raise VerificationError("bad_algorithm", params.alg)
    if params.tag != TAG:
        raise VerificationError("bad_tag", params.tag)
    missing = [c for c in policy.required_components if c not in params.components]
    if missing:
        raise VerificationError("insufficient_coverage", ",".join(missing))

    # 3. Key lookup (unknown / revoked keys are fatal).
    trust.maybe_reload()
    try:
        tkey = trust.get(params.keyid)
    except UnknownKeyError:
        raise VerificationError("unknown_key", params.keyid) from None
    except RevokedKeyError:
        raise VerificationError("revoked_key", params.keyid) from None

    # 4. Freshness / replay.
    if params.created > now + policy.max_clock_skew:
        raise VerificationError("not_yet_valid", f"created={params.created} now={now}")
    if params.expires is None:
        raise VerificationError("missing_expiry")
    if params.expires - params.created > policy.max_ttl:
        raise VerificationError("ttl_too_long", str(params.expires - params.created))
    if now > params.expires + policy.max_clock_skew:
        raise VerificationError("expired", f"expired at {params.expires}, now {now}")
    if policy.expected_nonce is not None and params.nonce != policy.expected_nonce:
        raise VerificationError("nonce_mismatch", "response not bound to this request (replay?)")
    if policy.require_nonce and not params.nonce:
        raise VerificationError("nonce_missing")

    # 5. Cryptographic check.
    base = signature_base(
        params, status=status, method=method, path=path,
        headers=h, request_headers=request_headers,
    )
    if not verify_ed25519(tkey.public_key, signature, base):
        raise VerificationError("bad_signature", "Ed25519 verification failed")

    try:
        version = int(h.get("x-aegis-version", "0"))
    except ValueError:
        raise VerificationError("malformed_version") from None
    return VerificationResult(
        kid=params.keyid, created=params.created, expires=params.expires,
        nonce=params.nonce, version=version, components=params.components,
    )


class RollbackGuard:
    """Anti-downgrade: never accept an older content version than already seen."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}

    def check(self, path: str, version: int) -> None:
        if version < self._seen.get(path, 0):
            raise VerificationError(
                "rollback", f"version {version} < last seen {self._seen[path]} for {path}"
            )

    def commit(self, path: str, version: int) -> None:
        if version > self._seen.get(path, 0):
            self._seen[path] = version

    def snapshot(self) -> dict[str, int]:
        return dict(self._seen)

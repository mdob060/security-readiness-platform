"""Unit + property tests for signing / verification (doc section 10)."""
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aegis.core.crypto import SigningKey, TrustStore, content_digest, entry_for, verify_content_digest
from aegis.core.signatures import (
    RollbackGuard,
    VerificationError,
    VerificationPolicy,
    parse_signature_input,
    sign_response,
    verify_response,
)

KEY = SigningKey.generate("k1")
TRUST = TrustStore.of(KEY)
PATH = "/content/index.html"


def make(body=b"hello", status=200, ttl=300, nonce=None, now=None, key=KEY, path=PATH, ctype="text/html"):
    h = sign_response(key, method="GET", path=path, status=status, body=body,
                      headers={"content-type": ctype, "x-aegis-version": "3"}, ttl=ttl, nonce=nonce, now=now)
    return h


def verify(h, body=b"hello", status=200, path=PATH, policy=None, trust=TRUST, now=None):
    return verify_response(trust, method="GET", path=path, status=status, headers=h, body=body,
                           policy=policy, now=now)


def code_of(fn):
    with pytest.raises(VerificationError) as ei:
        fn()
    return ei.value.code


def test_roundtrip():
    r = verify(make())
    assert r.kid == "k1" and r.version == 3


def test_digest_format():
    assert content_digest(b"") == "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
    assert verify_content_digest(content_digest(b"x"), b"x")
    assert not verify_content_digest("sha-512=:AAAA:", b"x")
    assert not verify_content_digest("garbage", b"x")


def test_body_tamper_detected():
    assert code_of(lambda: verify(make(), body=b"hellO")) == "digest_mismatch"


def test_digest_recomputed_still_fails():
    h = make()
    h["content-digest"] = content_digest(b"evil")
    assert code_of(lambda: verify(h, body=b"evil")) == "bad_signature"


@pytest.mark.parametrize("header", ["signature", "signature-input"])
def test_missing_signature(header):
    h = make()
    del h[header]
    assert code_of(lambda: verify(h)) == "missing_signature"


def test_missing_digest():
    h = make()
    del h["content-digest"]
    assert code_of(lambda: verify(h)) == "missing_digest"


def test_signed_header_changed():
    h = make()
    h["content-type"] = "text/plain"
    assert code_of(lambda: verify(h)) == "bad_signature"


def test_status_bound():
    assert code_of(lambda: verify(make(status=404), status=200)) == "bad_signature"


def test_path_bound():
    assert code_of(lambda: verify(make(path="/content/promo.html"))) == "bad_signature"


def test_unknown_and_revoked_key():
    other = SigningKey.generate("evil")
    assert code_of(lambda: verify(make(key=other))) == "unknown_key"
    revoked = TrustStore.from_dict({"keys": [entry_for(KEY, "revoked")]})
    assert code_of(lambda: verify(make(), trust=revoked)) == "revoked_key"


def test_retired_key_still_verifies():
    retired = TrustStore.from_dict({"keys": [entry_for(KEY, "retired")]})
    assert verify(make(), trust=retired).kid == "k1"


def test_forged_with_claimed_kid():
    attacker = SigningKey(kid="k1", private_key=SigningKey.generate("x").private_key)
    assert code_of(lambda: verify(make(key=attacker))) == "bad_signature"


def test_expiry_and_clock_skew():
    now = int(time.time())
    assert code_of(lambda: verify(make(ttl=10, now=now - 100))) == "expired"
    assert code_of(lambda: verify(make(now=now + 3600))) == "not_yet_valid"
    assert code_of(lambda: verify(make(ttl=99999))) == "ttl_too_long"


def test_nonce_binding():
    h = make(nonce="a" * 32)
    assert verify(h, policy=VerificationPolicy(expected_nonce="a" * 32)).nonce == "a" * 32
    assert code_of(lambda: verify(h, policy=VerificationPolicy(expected_nonce="b" * 32))) == "nonce_mismatch"
    assert code_of(lambda: verify(make(), policy=VerificationPolicy(require_nonce=True))) == "nonce_missing"


def test_insufficient_coverage():
    h = make()
    params = parse_signature_input(h["signature-input"])
    assert '"content-digest"' in params.components
    policy = VerificationPolicy(required_components=('"x-not-covered"',))
    assert code_of(lambda: verify(h, policy=policy)) == "insufficient_coverage"


@pytest.mark.parametrize("bad", [
    "aegis=", "other=(\"@status\");created=1;keyid=\"k1\"", "aegis=(\"@status\" \"@status\");created=1;keyid=\"k1\"",
    "aegis=(\"@status\");created=1;keyid=\"k1\";junk", "aegis=(\"@status\");keyid=\"k1\"",
])
def test_malformed_signature_input(bad):
    h = make()
    h["signature-input"] = bad
    assert code_of(lambda: verify(h)) == "malformed_signature"


def test_rollback_guard():
    g = RollbackGuard()
    g.commit(PATH, 5)
    g.check(PATH, 5)
    g.check(PATH, 6)
    with pytest.raises(VerificationError):
        g.check(PATH, 4)


@settings(max_examples=150, deadline=None)
@given(st.binary(max_size=4096))
def test_property_any_body_roundtrips(body):
    assert verify(make(body=body), body=body).kid == "k1"


@settings(max_examples=200, deadline=None)
@given(st.binary(min_size=1, max_size=2048), st.data())
def test_property_any_single_bit_flip_rejected(body, data):
    h = make(body=body)
    i = data.draw(st.integers(0, len(body) - 1))
    bit = data.draw(st.integers(0, 7))
    tampered = body[:i] + bytes([body[i] ^ (1 << bit)]) + body[i + 1:]
    with pytest.raises(VerificationError):
        verify(h, body=tampered)


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=300))
def test_property_parser_never_crashes(value):
    h = make()
    h["signature-input"] = value
    with pytest.raises(VerificationError):
        verify(h)

import time

import pytest
from cryptography.exceptions import InvalidTag

from aegis.core import e2e
from aegis.core.anomaly import AnomalyDetector, Sample
from aegis.core.breaker import CLOSED, HALF_OPEN, OPEN, CircuitBreaker


def test_e2e_roundtrip_and_aad_binding():
    priv, pub = e2e.new_client_key()
    env = e2e.encrypt_for(pub, b"secret", b"/api/secure-note")
    assert e2e.decrypt(priv, env, b"/api/secure-note") == b"secret"
    with pytest.raises(InvalidTag):
        e2e.decrypt(priv, env, b"/api/other")
    other, _ = e2e.new_client_key()
    with pytest.raises(InvalidTag):
        e2e.decrypt(other, env, b"/api/secure-note")


def test_breaker_transitions():
    b = CircuitBreaker("a", failure_threshold=2, cooldown=0.05, security_cooldown=0.1)
    b.record_failure("timeout")
    assert b.current_state() == CLOSED
    b.record_failure("timeout")
    assert b.current_state() == OPEN and not b.allow()
    time.sleep(0.06)
    assert b.current_state() == HALF_OPEN
    b.record_success()
    assert b.current_state() == CLOSED
    b.record_security_failure("bad_signature")
    assert b.current_state() == OPEN


def test_anomaly_advisory_flags_failures():
    d = AnomalyDetector(min_samples=20)
    for i in range(80):
        d.record(Sample(time.time(), "/x", "edge-a", 2.0 + (i % 3) * 0.1, 0.2, 1, 0, 0, True))
    for _ in range(4):
        d.record(Sample(time.time(), "/x", "edge-b", 450.0, 0.2, 2, 1, 0, True))
    rep = d.analyze()
    assert rep["advisory_only"] is True
    assert rep["anomalies"] and all(a["edge"] == "edge-b" for a in rep["anomalies"][:4])
    assert any(f["severity"] == "critical" for f in rep["findings"])

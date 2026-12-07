import json

from hypothesis import given, settings
from hypothesis import strategies as st

from aegis.core.crypto import SigningKey, b64d, canonical_json, verify_ed25519
from aegis.core.merkle import (
    TransparencyLog,
    consistency_proof,
    inclusion_path,
    leaf_hash,
    mth,
    verify_consistency,
    verify_inclusion,
)


def leaves(n):
    return tuple(leaf_hash(str(i).encode()) for i in range(n))


@settings(max_examples=60, deadline=None)
@given(st.integers(1, 70), st.data())
def test_inclusion_all_sizes(n, data):
    L = leaves(n)
    root = mth(L)
    i = data.draw(st.integers(0, n - 1))
    proof = inclusion_path(i, L)
    assert verify_inclusion(i, n, L[i], proof, root)
    assert not verify_inclusion(i, n, leaf_hash(b"forged"), proof, root)
    if proof:
        bad = list(proof)
        bad[0] = leaf_hash(b"x")
        assert not verify_inclusion(i, n, L[i], bad, root)


@settings(max_examples=60, deadline=None)
@given(st.integers(1, 70), st.data())
def test_consistency_all_sizes(n, data):
    L = leaves(n)
    m = data.draw(st.integers(1, n))
    proof = consistency_proof(m, L)
    assert verify_consistency(m, n, mth(L[:m]), mth(L), proof)
    if m < n:
        assert not verify_consistency(m, n, leaf_hash(b"rewritten"), mth(L), proof)


def test_log_persistence_and_tamper_detection(tmp_path):
    key = SigningKey.generate("audit")
    p = tmp_path / "log.jsonl"
    log = TransparencyLog(p, key)
    for i in range(10):
        log.append({"i": i, "decision": "accepted"})
    root = log.root()
    sth = log.signed_tree_head()
    sig = b64d(sth.pop("signature"))
    sth.pop("public_key")
    assert verify_ed25519(key.public_key, sig, canonical_json(sth))

    reloaded = TransparencyLog(p, key)
    assert reloaded.integrity_ok and reloaded.root() == root

    lines = p.read_text().splitlines()
    rec = json.loads(lines[3])
    rec["entry"]["decision"] = "rejected"  # an insider rewrites history
    lines[3] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    assert not TransparencyLog(p, key).integrity_ok

import pytest

from aegis.core.bft import Observation, QuorumAggregator, SignedObservation
from aegis.core.crypto import SigningKey

N, F = 7, 2
KEYS = {f"n{i}": SigningKey.generate(f"n{i}") for i in range(N)}
AGG = QuorumAggregator({k: v.public_key for k, v in KEYS.items()}, F)


def vote(node, verdict, rnd=1, edge="edge-a"):
    return SignedObservation.create(KEYS[node], Observation(node, rnd, edge, verdict, ""))


def test_requires_3f_plus_1():
    with pytest.raises(ValueError):
        QuorumAggregator({k: v.public_key for k, v in list(KEYS.items())[:6]}, 2)


def test_honest_majority_commits_despite_f_liars():
    votes = [vote(f"n{i}", "tampered") for i in range(5)] + [vote("n5", "healthy"), vote("n6", "healthy")]
    r = AGG.aggregate(1, "edge-a", votes)
    assert r.verdict == "tampered" and len(r.certificate) == 5


def test_no_quorum_when_split():
    votes = [vote(f"n{i}", "healthy") for i in range(4)] + [vote(f"n{i}", "tampered") for i in range(4, 7)]
    assert AGG.aggregate(1, "edge-a", votes).verdict == "no_quorum"


def test_duplicate_votes_count_once():
    votes = [vote("n0", "healthy")] * 7
    assert AGG.aggregate(1, "edge-a", votes).votes == {"healthy": 1}


def test_equivocation_discards_node():
    votes = [vote(f"n{i}", "healthy") for i in range(5)] + [vote("n0", "tampered")]
    r = AGG.aggregate(1, "edge-a", votes)
    assert r.equivocators == ["n0"] and r.verdict == "no_quorum"


def test_forged_and_outsider_votes_rejected():
    outsider = SigningKey.generate("x")
    forged = SignedObservation.create(outsider, Observation("n1", 1, "edge-a", "tampered", ""))
    stranger = SignedObservation.create(outsider, Observation("mallory", 1, "edge-a", "tampered", ""))
    r = AGG.aggregate(1, "edge-a", [forged, stranger])
    reasons = {x["reason"] for x in r.rejected}
    assert reasons == {"bad_signature", "not_a_member"} and r.verdict == "no_quorum"


def test_round_and_edge_isolation():
    votes = [vote(f"n{i}", "healthy", rnd=2) for i in range(7)]
    assert AGG.aggregate(1, "edge-a", votes).verdict == "no_quorum"
    assert AGG.aggregate(2, "edge-b", votes).verdict == "no_quorum"

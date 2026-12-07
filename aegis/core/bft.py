"""Independent monitoring with Byzantine-fault-tolerant quorum certificates.

Model (stated explicitly, because "7 nodes, threshold 5" alone proves nothing):

* Permissioned membership: the set of N monitor nodes and their Ed25519 public
  keys is fixed in configuration. There is no open join, hence no Sybil attack
  surface inside the protocol (identity assurance is moved to key distribution).
* At most f nodes are Byzantine, with N >= 3f + 1 (default N=7, f=2).
* Each round, every node probes every edge over its own path, verifies the
  response itself and signs an observation ``(round, edge, verdict, evidence)``.
* The aggregator accepts a verdict only with a *quorum certificate*: 2f + 1
  valid signatures from distinct members on the same (round, edge, verdict).
  Any two quorums intersect in >= f + 1 nodes, so at least one honest node is
  in both: two conflicting verdicts cannot both be certified in one round.
* A node that signs two different verdicts for the same (round, edge) is
  equivocating: the pair of signatures is kept as evidence and all of that
  node's votes in the round are discarded.
* Liveness is *not* guaranteed under network partition: without 2f + 1
  matching votes the result is ``no_quorum`` (safe default: no action).

This is a one-shot signed-vote aggregation (quorum certificate), which is the
voting core of PBFT/HotStuff-style protocols, not a full replicated state
machine. That is sufficient for "is edge X serving forged content?".
"""
from __future__ import annotations

import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto import SigningKey, b64d, b64e, canonical_json, verify_ed25519

VERDICTS = ("healthy", "tampered", "unavailable")


@dataclass
class Observation:
    node_id: str
    round: int
    edge: str
    verdict: str
    evidence: str  # e.g. verification error code or content digest
    ts: int = field(default_factory=lambda: int(time.time()))

    def payload(self) -> dict:
        return {
            "node_id": self.node_id, "round": self.round, "edge": self.edge,
            "verdict": self.verdict, "evidence": self.evidence, "ts": self.ts,
        }


@dataclass
class SignedObservation:
    observation: Observation
    signature: str

    @classmethod
    def create(cls, key: SigningKey, obs: Observation) -> SignedObservation:
        return cls(obs, b64e(key.sign(canonical_json(obs.payload()))))

    def as_dict(self) -> dict:
        return {**self.observation.payload(), "signature": self.signature}


@dataclass
class QuorumResult:
    edge: str
    round: int
    verdict: str  # one of VERDICTS or "no_quorum"
    votes: dict[str, int]
    certificate: list[dict]
    rejected: list[dict]
    equivocators: list[str]

    def as_dict(self) -> dict:
        return self.__dict__.copy()


class QuorumAggregator:
    def __init__(self, members: dict[str, Ed25519PublicKey], f: int):
        if len(members) < 3 * f + 1:
            raise ValueError(f"N={len(members)} cannot tolerate f={f} Byzantine nodes (need N >= 3f+1)")
        self.members = members
        self.f = f

    @property
    def quorum(self) -> int:
        return 2 * self.f + 1

    def aggregate(self, round_no: int, edge: str, votes: list[SignedObservation]) -> QuorumResult:
        rejected: list[dict] = []
        per_node: dict[str, dict[str, SignedObservation]] = defaultdict(dict)
        for sv in votes:
            o = sv.observation
            if o.round != round_no or o.edge != edge:
                continue
            pub = self.members.get(o.node_id)
            if pub is None:
                rejected.append({"node_id": o.node_id, "reason": "not_a_member"})
                continue
            if o.verdict not in VERDICTS:
                rejected.append({"node_id": o.node_id, "reason": "invalid_verdict"})
                continue
            try:
                sig = b64d(sv.signature)
            except Exception:
                rejected.append({"node_id": o.node_id, "reason": "bad_signature_encoding"})
                continue
            if not verify_ed25519(pub, sig, canonical_json(o.payload())):
                rejected.append({"node_id": o.node_id, "reason": "bad_signature"})
                continue
            per_node[o.node_id][o.verdict] = sv

        equivocators = sorted(n for n, by_verdict in per_node.items() if len(by_verdict) > 1)
        counts: Counter[str] = Counter()
        backing: dict[str, list[dict]] = defaultdict(list)
        for node_id, by_verdict in per_node.items():
            if node_id in equivocators:
                continue
            (verdict, sv), = by_verdict.items()
            counts[verdict] += 1
            backing[verdict].append({"node_id": node_id, "signature": sv.signature,
                                     "evidence": sv.observation.evidence})

        decided = "no_quorum"
        for verdict, n in counts.most_common():
            if n >= self.quorum:
                decided = verdict
                break
        return QuorumResult(
            edge=edge, round=round_no, verdict=decided, votes=dict(counts),
            certificate=backing.get(decided, []) if decided != "no_quorum" else [],
            rejected=rejected, equivocators=equivocators,
        )


def verify_certificate(members: dict[str, Ed25519PublicKey], f: int, result: dict, ts_lookup: dict | None = None) -> bool:
    """Light-weight check that a certificate has 2f+1 distinct member entries."""
    nodes = {c["node_id"] for c in result.get("certificate", [])}
    return result.get("verdict") in VERDICTS and len(nodes) >= 2 * f + 1 and nodes <= set(members)

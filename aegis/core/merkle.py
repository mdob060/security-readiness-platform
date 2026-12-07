"""Append-only transparency log (RFC 6962 / RFC 9162 Merkle tree).

* Leaves: ``SHA-256(0x00 || entry)``; nodes: ``SHA-256(0x01 || left || right)``.
* Inclusion proofs and consistency proofs exactly as RFC 9162 sections 2.1.3/2.1.4.
* Signed Tree Heads (STH) by a dedicated audit key.
* Entries are persisted as JSON lines; on start-up the file is replayed and
  every stored leaf hash is recomputed, so on-disk tampering is detected.

Note: a local file is *not* immutable storage. Production deployments must
ship STHs to external witnesses / WORM storage under separate administration.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from .crypto import SigningKey, b64e, canonical_json, sha256


def leaf_hash(entry: bytes) -> bytes:
    return sha256(b"\x00" + entry)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def _split(n: int) -> int:
    """Largest power of two strictly smaller than n (n >= 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def mth(leaves: tuple[bytes, ...]) -> bytes:
    n = len(leaves)
    if n == 0:
        return sha256(b"")
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(_mth_cached(leaves[:k]), _mth_cached(leaves[k:]))


# Hook kept for clarity; trees in the lab are small, O(n) recomputation is fine.
_mth_cached = mth


def inclusion_path(index: int, leaves: tuple[bytes, ...]) -> list[bytes]:
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError(index)
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_path(index, leaves[:k]) + [_mth_cached(leaves[k:])]
    return inclusion_path(index - k, leaves[k:]) + [_mth_cached(leaves[:k])]


def verify_inclusion(index: int, tree_size: int, leaf: bytes, proof: list[bytes], root: bytes) -> bool:
    """RFC 9162 section 2.1.3.2."""
    if index >= tree_size or index < 0:
        return False
    fn, sn, r = index, tree_size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def _subproof(m: int, leaves: tuple[bytes, ...], complete: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if complete else [_mth_cached(leaves)]
    k = _split(n)
    if m <= k:
        return _subproof(m, leaves[:k], complete) + [_mth_cached(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [_mth_cached(leaves[:k])]


def consistency_proof(old_size: int, leaves: tuple[bytes, ...]) -> list[bytes]:
    if not 0 < old_size <= len(leaves):
        raise ValueError("invalid sizes")
    if old_size == len(leaves):
        return []
    return _subproof(old_size, leaves, True)


def verify_consistency(first: int, second: int, first_hash: bytes, second_hash: bytes, proof: list[bytes]) -> bool:
    """RFC 9162 section 2.1.4.2."""
    if first > second or first <= 0:
        return False
    if first == second:
        return not proof and first_hash == second_hash
    proof = list(proof)
    if first & (first - 1) == 0:  # exact power of two
        proof.insert(0, first_hash)
    if not proof:
        return False
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_hash and sr == second_hash


class TransparencyLog:
    def __init__(self, path: Path | None, audit_key: SigningKey):
        self.path = Path(path) if path else None
        self.audit_key = audit_key
        self._leaves: list[bytes] = []
        self._entries: list[dict] = []
        self._lock = threading.Lock()
        self.integrity_ok = True
        self.integrity_detail = "empty"
        if self.path and self.path.exists():
            self._replay()

    # -- persistence -----------------------------------------------------
    def _replay(self) -> None:
        assert self.path
        for lineno, line in enumerate(self.path.read_text().splitlines()):
            if not line.strip():
                continue
            rec = json.loads(line)
            entry = rec["entry"]
            lh = leaf_hash(canonical_json(entry))
            if b64e(lh) != rec.get("leaf_hash"):
                self.integrity_ok = False
                self.integrity_detail = f"leaf {lineno} hash mismatch: log file was modified"
            self._leaves.append(lh)
            self._entries.append(entry)
        if self.integrity_ok:
            self.integrity_detail = f"replayed {len(self._leaves)} entries, all hashes valid"

    # -- API ---------------------------------------------------------------
    def append(self, entry: dict) -> int:
        data = canonical_json(entry)
        lh = leaf_hash(data)
        with self._lock:
            index = len(self._leaves)
            self._leaves.append(lh)
            self._entries.append(entry)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"index": index, "leaf_hash": b64e(lh), "entry": entry},
                                        ensure_ascii=False) + "\n")
        return index

    @property
    def size(self) -> int:
        return len(self._leaves)

    def root(self, size: int | None = None) -> bytes:
        size = self.size if size is None else size
        return _mth_cached(tuple(self._leaves[:size]))

    def signed_tree_head(self) -> dict:
        size = self.size
        head = {
            "tree_size": size,
            "root_hash": b64e(self.root(size)),
            "timestamp": int(time.time()),
            "log_id": self.audit_key.kid,
        }
        head["signature"] = b64e(self.audit_key.sign(canonical_json(head)))
        head["public_key"] = self.audit_key.public_b64
        return head

    def entries(self, start: int = 0, limit: int = 50) -> list[dict]:
        out = []
        for i in range(max(start, 0), min(start + limit, self.size)):
            out.append({"index": i, "leaf_hash": b64e(self._leaves[i]), "entry": self._entries[i]})
        return out

    def proof(self, index: int, tree_size: int | None = None) -> dict:
        size = self.size if tree_size is None else tree_size
        leaves = tuple(self._leaves[:size])
        return {
            "index": index,
            "tree_size": size,
            "leaf_hash": b64e(leaves[index]),
            "entry": self._entries[index],
            "audit_path": [b64e(p) for p in inclusion_path(index, leaves)],
            "root_hash": b64e(_mth_cached(leaves)),
        }

    def consistency(self, old_size: int, new_size: int | None = None) -> dict:
        new_size = self.size if new_size is None else new_size
        leaves = tuple(self._leaves[:new_size])
        return {
            "first": old_size,
            "second": new_size,
            "first_root": b64e(_mth_cached(leaves[:old_size])),
            "second_root": b64e(_mth_cached(leaves)),
            "proof": [b64e(p) for p in consistency_proof(old_size, leaves)],
        }

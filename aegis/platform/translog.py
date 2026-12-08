"""Cluster-wide transparency log (RFC 9162 Merkle tree) stored in the database.

Every gateway appends to the same log; indices are allocated under a database
lock (PostgreSQL advisory lock / SQLite writer lock) so the tree is identical
whichever node is asked. The leader periodically signs a checkpoint (Signed
Tree Head). ``verify()`` recomputes every leaf from its stored entry and checks
every signed checkpoint, so editing or deleting a row in the database is
detected - even by an attacker with database access but without the audit key.
"""
from __future__ import annotations

import json
import time

from sqlalchemy import func, select, text

from aegis.core.crypto import SigningKey, b64d, b64e, canonical_json, verify_ed25519
from aegis.core.merkle import inclusion_path, leaf_hash, mth, verify_inclusion
from aegis.db.models import Checkpoint, LogEntry
from aegis.db.session import Database

ADVISORY_KEY = 0x4AE615


class SharedLog:
    def __init__(self, db: Database, audit_key: SigningKey):
        self.db = db
        self.key = audit_key
        self._leaves: list[bytes] = []
        self._roots: dict[int, bytes] = {}

    async def append(self, entry: dict) -> int:
        return (await self.append_many([entry]))[0]

    async def append_many(self, entries: list[dict]) -> list[int]:
        if not entries:
            return []
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                if not self.db.is_sqlite:
                    await s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": ADVISORY_KEY})
                start = (await s.scalar(select(func.max(LogEntry.idx))))
                start = 0 if start is None else start + 1
                out = []
                for i, e in enumerate(entries):
                    e = {"ts": int(time.time()), **e}
                    data = canonical_json(e)
                    s.add(LogEntry(idx=start + i, ts=time.time(), entry=data.decode(), leaf=leaf_hash(data).hex()))
                    out.append(start + i)
        return out

    async def sync(self) -> int:
        async with self.db.sessions() as s:
            rows = (await s.execute(select(LogEntry.idx, LogEntry.leaf).where(LogEntry.idx >= len(self._leaves))
                                    .order_by(LogEntry.idx))).all()
        for idx, leaf in rows:
            if idx != len(self._leaves):  # gap (deleted row): reload from scratch
                self._leaves, self._roots = [], {}
                return await self._full_reload()
            self._leaves.append(bytes.fromhex(leaf))
        return len(self._leaves)

    async def _full_reload(self) -> int:
        async with self.db.sessions() as s:
            rows = (await s.execute(select(LogEntry.leaf).order_by(LogEntry.idx))).scalars().all()
        self._leaves = [bytes.fromhex(x) for x in rows]
        return len(self._leaves)

    @property
    def size(self) -> int:
        return len(self._leaves)

    def root(self, size: int | None = None) -> bytes:
        size = self.size if size is None else size
        if size not in self._roots:
            self._roots[size] = mth(tuple(self._leaves[:size]))
            if len(self._roots) > 64:
                self._roots.pop(next(iter(self._roots)))
        return self._roots[size]

    async def signed_tree_head(self) -> dict:
        await self.sync()
        head = {"tree_size": self.size, "root_hash": b64e(self.root()), "timestamp": int(time.time()),
                "log_id": self.key.kid}
        head["signature"] = b64e(self.key.sign(canonical_json(head)))
        head["public_key"] = self.key.public_b64
        return head

    async def checkpoint(self) -> dict:
        """Persist a signed checkpoint (leader only)."""
        head = await self.signed_tree_head()
        async with self.db.sessions() as s, s.begin():
            last = await s.scalar(select(Checkpoint).order_by(Checkpoint.id.desc()).limit(1))
            if last is None or last.size != head["tree_size"]:
                s.add(Checkpoint(size=head["tree_size"], root=b64d(head["root_hash"]).hex(),
                                 signature=head["signature"], kid=self.key.kid, ts=head["timestamp"]))
        return head

    async def entries(self, start: int = 0, limit: int = 50, newest_first: bool = True) -> list[dict]:
        async with self.db.sessions() as s:
            q = select(LogEntry)
            q = q.order_by(LogEntry.idx.desc()) if newest_first else q.where(LogEntry.idx >= start).order_by(LogEntry.idx)
            rows = (await s.execute(q.limit(limit))).scalars().all()
        return [{"index": r.idx, "leaf_hash": r.leaf, "entry": json.loads(r.entry)} for r in rows]

    async def proof(self, index: int) -> dict:
        await self.sync()
        leaves = tuple(self._leaves)
        path = inclusion_path(index, leaves)
        root = self.root()
        return {"index": index, "tree_size": len(leaves), "leaf_hash": leaves[index].hex(),
                "audit_path": [p.hex() for p in path], "root_hash": root.hex(),
                "verified": verify_inclusion(index, len(leaves), leaves[index], path, root)}

    async def verify(self) -> dict:
        """Full audit: recompute every leaf and check every signed checkpoint."""
        t0 = time.perf_counter()
        async with self.db.sessions() as s:
            rows = (await s.execute(select(LogEntry).order_by(LogEntry.idx))).scalars().all()
            cps = (await s.execute(select(Checkpoint).order_by(Checkpoint.id))).scalars().all()
        problems: list[str] = []
        leaves: list[bytes] = []
        for expected, r in enumerate(rows):
            if r.idx != expected:
                problems.append(f"entry #{expected} is missing (deleted row)")
                break
            lh = leaf_hash(r.entry.encode())
            if lh.hex() != r.leaf:
                problems.append(f"entry #{r.idx} was modified (leaf hash mismatch)")
            leaves.append(lh)
        pub = self.key.public_key
        checked = 0
        for cp in cps:
            head = {"tree_size": cp.size, "root_hash": b64e(bytes.fromhex(cp.root)), "timestamp": int(cp.ts),
                    "log_id": cp.kid}
            if not verify_ed25519(pub, b64d(cp.signature), canonical_json(head)):
                problems.append(f"checkpoint size={cp.size} has an invalid signature")
                continue
            if cp.size > len(leaves):
                problems.append(f"log shrank below signed checkpoint size={cp.size} (truncation)")
                continue
            if mth(tuple(leaves[:cp.size])).hex() != cp.root:
                problems.append(f"history rewritten: root at size={cp.size} differs from the signed checkpoint")
            checked += 1
        self._leaves, self._roots = leaves, {}
        return {"ok": not problems, "size": len(leaves), "checkpoints_checked": checked,
                "problems": problems[:20], "ms": round((time.perf_counter() - t0) * 1000, 1),
                "root_hash": b64e(self.root()) if leaves else None}

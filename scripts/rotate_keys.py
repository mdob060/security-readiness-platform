#!/usr/bin/env python3
"""Rotate or revoke origin signing keys.

  rotate : create a new active key; the old one becomes 'retired' (still verifies
           until --retire-hours elapse - lets cached content expire gracefully).
  revoke : mark a kid as 'revoked' - every response signed with it is rejected
           immediately (key compromise).
  list   : show the trust store.

The gateway hot-reloads keys/public/trusted_keys.json; restart the origin to
pick up a new ACTIVE key.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aegis.core.crypto import SigningKey, entry_for  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["rotate", "revoke", "list"])
    ap.add_argument("--kid", help="kid to revoke")
    ap.add_argument("--dir", default="keys")
    args = ap.parse_args()
    root = Path(args.dir)
    tf = root / "public" / "trusted_keys.json"
    store = json.loads(tf.read_text())
    if args.action == "list":
        active = (root / "private" / "ACTIVE").read_text().strip() if (root / "private" / "ACTIVE").exists() else "?"
        for k in store["keys"]:
            print(f"{k['kid']:32} {k['status']:8} {'<- ACTIVE' if k['kid'] == active else ''}")
        return
    if args.action == "rotate":
        kid = "origin-" + time.strftime("%Y%m%d-%H%M%S")
        key = SigningKey.generate(kid)
        key.save(root / "private" / f"{kid}.pem")
        for k in store["keys"]:
            if k["status"] == "active":
                k["status"] = "retired"
        store["keys"].append(entry_for(key))
        (root / "private" / "ACTIVE").write_text(kid + "\n")
        print(f"[+] new active key {kid}; previous keys retired")
    else:
        if not args.kid:
            ap.error("--kid required for revoke")
        hit = [k for k in store["keys"] if k["kid"] == args.kid]
        if not hit:
            ap.error(f"unknown kid {args.kid}")
        hit[0]["status"] = "revoked"
        print(f"[!] {args.kid} revoked")
    tf.write_text(json.dumps(store, indent=2) + "\n")


if __name__ == "__main__":
    main()

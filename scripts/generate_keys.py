#!/usr/bin/env python3
"""Generate the lab key material.

keys/private/<kid>.pem + keys/private/ACTIVE   -> mounted ONLY into the origin
keys/public/trusted_keys.json                  -> pinned trust store (gateway, monitor, browser)
keys/audit/audit.pem                           -> gateway transparency-log key
keys/admin_token                               -> lab control-plane token
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aegis.core.crypto import SigningKey, entry_for  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default="keys")
    ap.add_argument("--force", action="store_true", help="overwrite existing keys")
    args = ap.parse_args()
    root = Path(args.dir)
    trust_file = root / "public" / "trusted_keys.json"
    if trust_file.exists() and not args.force:
        print(f"[=] keys already exist in {root}/ (use --force to regenerate)")
    else:
        make_keys(root, trust_file)
    ensure_env()


def ensure_env() -> None:
    """Make sure .env holds a PostgreSQL password and the admin token (docker compose reads it)."""
    root = Path(__file__).resolve().parents[1]
    env = root / ".env"
    lines = env.read_text().splitlines() if env.exists() else []
    keys = {ln.split("=", 1)[0] for ln in lines if "=" in ln}
    if "AEGIS_DB_PASSWORD" not in keys:
        lines.append(f"AEGIS_DB_PASSWORD={secrets.token_urlsafe(24)}")
        print("[+] PostgreSQL password: generated (in .env)")
    # the containers run as the owner of keys/ and data/ (works with or without `make`)
    lines = [ln for ln in lines if not ln.startswith(("LOCAL_UID=", "LOCAL_GID="))]
    lines += [f"LOCAL_UID={os.getuid()}", f"LOCAL_GID={os.getgid()}"]
    tok = root / "keys" / "admin_token"
    if "AEGIS_ADMIN_TOKEN" not in keys and tok.exists():
        lines.append(f"AEGIS_ADMIN_TOKEN={tok.read_text().strip()}")
    env.write_text("\n".join(lines) + "\n")
    os.chmod(env, 0o600)
    (root / "data" / "origin").mkdir(parents=True, exist_ok=True)
    print("[i] first login: user 'admin'; the generated password is written to data/initial_admin_password.txt"
          " on first start")


def make_keys(root: Path, trust_file: Path) -> None:
    kid = "origin-" + time.strftime("%Y%m%d-%H%M%S")
    key = SigningKey.generate(kid)
    key.save(root / "private" / f"{kid}.pem")
    (root / "private" / "ACTIVE").write_text(kid + "\n")
    trust_file.parent.mkdir(parents=True, exist_ok=True)
    trust_file.write_text(json.dumps({"keys": [entry_for(key)]}, indent=2) + "\n")
    SigningKey.generate("aegis-audit").save(root / "audit" / "audit.pem")
    token = secrets.token_urlsafe(32)
    tok = root / "admin_token"
    tok.write_text(token + "\n")
    os.chmod(tok, 0o600)
    env = Path(__file__).resolve().parents[1] / ".env"
    lines = [ln for ln in (env.read_text().splitlines() if env.exists() else [])
             if not ln.startswith("AEGIS_ADMIN_TOKEN=")]
    env.write_text("\n".join(lines + [f"AEGIS_ADMIN_TOKEN={token}"]) + "\n")
    os.chmod(env, 0o600)
    (Path(__file__).resolve().parents[1] / "data").mkdir(exist_ok=True)
    for d in ("private", "audit"):
        os.chmod(root / d, 0o700)
    print(f"[+] origin signing key : {root}/private/{kid}.pem (kid={kid})")
    print(f"[+] trust store        : {trust_file}")
    print(f"[+] audit (log) key    : {root}/audit/audit.pem")
    print(f"[+] lab admin token    : {tok}  (also written to .env for docker compose)")


if __name__ == "__main__":
    main()

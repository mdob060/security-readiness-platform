#!/usr/bin/env python3
"""Manage AEGIS dashboard users from the command line.

    python scripts/manage_users.py list
    python scripts/manage_users.py add  <username> [--role admin|viewer] [--name "Display"]
    python scripts/manage_users.py passwd <username>
    python scripts/manage_users.py delete <username>

Passwords are prompted (never passed on the command line) and stored as scrypt hashes
in data/users.json (override with --file). Restart the gateway after changes
(`docker compose restart gateway`) so it reloads the file.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aegis.gateway.auth import ROLES, UserStore  # noqa: E402


def ask() -> str:
    a = getpass.getpass("New password: ")
    if a != getpass.getpass("Repeat password: "):
        sys.exit("passwords do not match")
    return a


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default="data/users.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    a = sub.add_parser("add")
    a.add_argument("username")
    a.add_argument("--role", choices=ROLES, default="viewer")
    a.add_argument("--name", default="")
    sub.add_parser("passwd").add_argument("username")
    sub.add_parser("delete").add_argument("username")
    args = ap.parse_args()
    store = UserStore(Path(args.file))
    try:
        if args.cmd == "list":
            for u in store.public():
                print(f"{u['username']:20} {u['role']:7} {u['display_name']}")
        elif args.cmd == "add":
            store.add(args.username, ask(), args.role, display_name=args.name)
            print(f"[+] added {args.username} ({args.role})")
        elif args.cmd == "passwd":
            store.set_password(args.username, ask())
            print(f"[+] password changed for {args.username}")
        elif args.cmd == "delete":
            store.delete(args.username)
            print(f"[+] deleted {args.username}")
    except (KeyError, ValueError) as exc:
        sys.exit(f"error: {exc}")


if __name__ == "__main__":
    main()

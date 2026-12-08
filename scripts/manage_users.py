#!/usr/bin/env python3
"""Manage AEGIS users directly in the database (break-glass / first setup).

    python3 scripts/manage_users.py list
    python3 scripts/manage_users.py passwd admin            # reset a password (prompted)
    python3 scripts/manage_users.py add alice --role analyst --org demo-bank
    python3 scripts/manage_users.py mfa-off admin           # remove TOTP from a locked-out account
    python3 scripts/manage_users.py delete alice

The database URL comes from AEGIS_DB_URL (default sqlite+aiosqlite:///data/aegis.db).
With Docker:  docker compose exec gw-1 python scripts/manage_users.py list
(the gateway image already has AEGIS_DB_URL pointing at PostgreSQL).
Day-to-day user management is in the web console (Users page).
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sqlalchemy import delete, select  # noqa: E402

from aegis.db.models import Organization, Session, User  # noqa: E402
from aegis.db.session import Database  # noqa: E402
from aegis.platform.security import ROLES, hash_password, password_problem  # noqa: E402


def ask_password() -> str:
    while True:
        pw = getpass.getpass("new password: ")
        problem = password_problem(pw)
        if problem:
            print(f"  {problem}")
            continue
        if getpass.getpass("repeat: ") == pw:
            return pw
        print("  passwords differ")


async def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["list", "add", "passwd", "delete", "mfa-off"])
    ap.add_argument("username", nargs="?")
    ap.add_argument("--role", default="viewer", choices=list(ROLES))
    ap.add_argument("--org", help="organization slug (required except for superadmin)")
    ap.add_argument("--name", default="")
    args = ap.parse_args()
    db = Database(os.environ.get("AEGIS_DB_URL", "sqlite+aiosqlite:///data/aegis.db"))
    await db.create_schema()
    try:
        async with db.sessions() as s, s.begin():
            if args.cmd == "list":
                orgs = {o.id: o.slug for o in (await s.execute(select(Organization))).scalars()}
                for u in (await s.execute(select(User).order_by(User.id))).scalars():
                    print(f"{u.username:20} {u.role:11} {orgs.get(u.org_id, '*'):16} "
                          f"{'active' if u.active else 'disabled':9} {'mfa' if u.totp_secret else ''}")
                return 0
            if not args.username:
                ap.error("username required")
            user = await s.scalar(select(User).where(User.username == args.username))
            if args.cmd == "add":
                if user:
                    print("user exists")
                    return 1
                org_id = None
                if args.role != "superadmin":
                    org = await s.scalar(select(Organization).where(Organization.slug == (args.org or "")))
                    if org is None:
                        print("--org <slug> is required and must exist")
                        return 1
                    org_id = org.id
                s.add(User(username=args.username, display_name=args.name or args.username,
                           password_hash=hash_password(ask_password()), role=args.role, org_id=org_id))
            elif user is None:
                print("no such user")
                return 1
            elif args.cmd == "passwd":
                user.password_hash = hash_password(ask_password())
                user.active = True
                await s.execute(delete(Session).where(Session.user_id == user.id))
            elif args.cmd == "mfa-off":
                user.totp_secret = None
            elif args.cmd == "delete":
                await s.delete(user)
        print("ok")
        return 0
    finally:
        await db.dispose()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

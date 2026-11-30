"""Inspection tool: show a record's migration state and demonstrate its login.

    python inspect_tool.py show user0007
    python inspect_tool.py random
    python inspect_tool.py login user0007
    python inspect_tool.py login user0007 --wrong
"""

import argparse
import json
import random
import time

import config
from store import Store
from auth import LoginService, LoginResult


STATE_LABEL = {
    "md5": "LEGACY  (unsalted MD5 - vulnerable to offline cracking)",
    "argon2id": "MIGRATED (native Argon2id - per-user salt)",
    "argon2wrap": "WRAPPED  (Argon2id over the old MD5 digest)",
}


def load_plaintexts():
    try:
        with open("plaintexts.json", "r", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}


def show_record(store, username):
    row = store.get(username)
    if row is None:
        print(f"No such user: {username}")
        return None
    print("-" * 58)
    print(f" Record: {username}")
    print("-" * 58)
    print(f"   scheme ........ {row['scheme']}")
    print(f"   state ......... {STATE_LABEL.get(row['scheme'], row['scheme'])}")
    preview = row["hash"] if len(row["hash"]) <= 48 else row["hash"][:45] + "..."
    print(f"   stored hash ... {preview}")
    print(f"   migrated_at ... {row['migrated_at'] or '(never)'}")
    print(f"   fail count .... {row['failed_attempts']}")
    wait = row["retry_after"] - time.time()
    print(f"   throttled ..... {('yes, ' + f'{wait:.0f}s') if wait > 0 else 'no'}")
    print(f"   reset needed .. {'YES (known-weak password)' if row['force_reset'] else 'no'}")
    print("-" * 58)
    return row


def do_login(store, username, wrong):
    row = show_record(store, username)
    if row is None:
        return
    real = load_plaintexts().get(username)
    if real is None:
        print("No ground-truth password available for this user.")
        return

    password = real + "_WRONG" if wrong else real
    before = row["scheme"]

    svc = LoginService(store)
    print(f"\n   Attempting login ({'WRONG' if wrong else 'correct'} password)...")
    result = svc.login(username, password, ip="203.0.113.5")

    after = store.get(username)["scheme"]
    pretty = {
        LoginResult.OK: "SUCCESS (already modern; verified with Argon2id)",
        LoginResult.MIGRATED: "SUCCESS (verified, then rehashed to Argon2id)",
        LoginResult.BAD_PASSWORD: "REJECTED (wrong password)",
        LoginResult.THROTTLED: "THROTTLED (backoff delay in effect)",
        LoginResult.RATE_LIMITED: "RATE-LIMITED (too many requests from this IP)",
        LoginResult.NO_SUCH_USER: "REJECTED (no such user)",
    }
    print(f"   result ........ {pretty.get(result, result)}")
    if result in (LoginResult.OK, LoginResult.MIGRATED) and svc.reset_required(username):
        print("   note .......... password is known-weak, user must reset it now")
    print(f"   scheme before . {before}")
    if before != after:
        print(f"   scheme after .. {after}   (migrated on this login)")
    else:
        print(f"   scheme after .. {after}")
    print()


def main():
    ap = argparse.ArgumentParser(description="Inspect a record and demonstrate login")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_show = sub.add_parser("show")
    p_show.add_argument("username")

    sub.add_parser("random")

    p_login = sub.add_parser("login")
    p_login.add_argument("username")
    p_login.add_argument("--wrong", action="store_true")

    args = ap.parse_args()
    store = Store(config.DB_PATH)

    if args.cmd == "show":
        show_record(store, args.username)
    elif args.cmd == "random":
        rows = store.all_rows()
        if not rows:
            print("Database is empty -- run generate_users.py first.")
            return
        show_record(store, random.choice(rows)["username"])
    elif args.cmd == "login":
        do_login(store, args.username, args.wrong)


if __name__ == "__main__":
    main()

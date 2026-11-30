"""End-to-end console demo: generate, crack, migrate, crack again, defend, wrap.

    python demo.py
    python demo.py --slice 12 --budget 8
"""

import argparse
import json
import time

from argon2 import PasswordHasher

import config
import generate_users
import crack_demo
from store import Store
from auth import LoginService, LoginResult, backoff_delay


def banner(text):
    print("\n" + "#" * 62)
    print("#  " + text)
    print("#" * 62)


def main():
    ap = argparse.ArgumentParser(description="End-to-end migration demo")
    ap.add_argument("--group", type=int, default=config.GROUP_NUMBER)
    ap.add_argument("--users", type=int, default=config.NUM_USERS)
    ap.add_argument("--slice", type=int, default=10)
    ap.add_argument("--budget", type=float, default=8.0)
    args = ap.parse_args()

    ph = PasswordHasher(
        time_cost=config.ARGON2_TIME_COST,
        memory_cost=config.ARGON2_MEMORY_COST,
        parallelism=config.ARGON2_PARALLELISM,
        hash_len=config.ARGON2_HASH_LEN,
        salt_len=config.ARGON2_SALT_LEN,
    )

    banner("STEP 1  Generate the legacy user table (all unsalted MD5)")
    generate_users.build(args.group, args.users)

    store = Store(config.DB_PATH)
    plaintexts = json.load(open("plaintexts.json", encoding="utf-8"))
    wordlist = crack_demo.load_wordlist()
    print(" Scheme counts:", store.counts())

    banner("STEP 2  Offline attack on a slice -- BEFORE migration (MD5)")
    slice_rows = store.slice(args.slice)
    slice_users = [r["username"] for r in slice_rows]
    crack_demo.report(slice_rows, wordlist, args.budget, ph)

    banner("STEP 3  Those users log in -> rehash-on-login to Argon2id")
    svc = LoginService(store)
    migrated = 0
    for u in slice_users:
        if svc.login(u, plaintexts[u], ip=f"198.51.100.{migrated % 250}") == LoginResult.MIGRATED:
            migrated += 1
    print(f" {migrated}/{len(slice_users)} slice accounts migrated on login.")
    print(" Scheme counts:", store.counts(),
          " <- MD5 and Argon2id now coexist (mid-migration state)")

    banner("STEP 4  Offline attack on the SAME slice -- AFTER migration")
    slice_rows_after = [store.get(u) for u in slice_users]
    crack_demo.report(slice_rows_after, wordlist, args.budget, ph)

    banner("STEP 5  Online defenses for the migration window")
    victim = next(r["username"] for r in store.all_rows() if r["scheme"] == "md5")
    print(f" First wrong-password attempts on {victim}:")
    for i in range(1, config.FAIL_THRESHOLD + 2):
        res = svc.login(victim, "not-the-password", ip="203.0.113.9")
        print(f"   attempt {i}: {res}")
    svc.store.clear_failures(victim)
    print(f"\n Backoff after N failures in a row "
          f"(first {config.FAIL_THRESHOLD} free, cap {config.BACKOFF_CAP_SECONDS}s):")
    for n in range(1, 9):
        print(f"   {n} failures -> wait {backoff_delay(n):.0f}s before the next try")
    print(" The delay is capped and resets on a correct login, so the real user")
    print(" is never locked out and the lock cannot be turned into a DoS.")

    print(f"\n Flooding the login endpoint from one IP "
          f"(limit {config.MAX_REQUESTS_PER_IP}/{config.IP_WINDOW_SECONDS}s):")
    limited_at = None
    for i in range(1, config.MAX_REQUESTS_PER_IP + 4):
        if svc.login(f"user{i:04d}", "whatever", ip="203.0.113.77") == LoginResult.RATE_LIMITED and limited_at is None:
            limited_at = i
    print(f"   per-IP rate limit kicked in at request #{limited_at}.")
    print(" These only slow online guessing, not offline cracking of a stolen DB.")

    banner("STEP 6  Close the window: wrap any leftover MD5 (inactive users)")
    remaining = [r for r in store.all_rows() if r["scheme"] == "md5"]
    print(f" Leftover raw-MD5 accounts (never logged in): {len(remaining)}")
    for r in remaining:
        store.wrap_in_argon2(r["username"], ph.hash(r["hash"]))
    print(" Scheme counts:", store.counts())
    print(" No raw MD5 remains: a fresh DB theft now yields zero fast hashes.")

    banner("Done. Try the inspection tool:  python inspect_tool.py random")


if __name__ == "__main__":
    main()

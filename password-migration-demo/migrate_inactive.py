"""Close the migration window for users who never logged in.

Each leftover MD5 record is wrapped as argon2id(md5_hex(password)) without
knowing the password, so no fast unsalted hashes remain in the database. The
wrapper is peeled to a clean argon2id(password) the next time the user logs in.

    python migrate_inactive.py
    python migrate_inactive.py --dry-run
"""

import argparse

from argon2 import PasswordHasher

import config
from store import Store


def main():
    ap = argparse.ArgumentParser(description="Wrap leftover MD5 records in Argon2id")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    store = Store(config.DB_PATH)
    ph = PasswordHasher(
        time_cost=config.ARGON2_TIME_COST,
        memory_cost=config.ARGON2_MEMORY_COST,
        parallelism=config.ARGON2_PARALLELISM,
        hash_len=config.ARGON2_HASH_LEN,
        salt_len=config.ARGON2_SALT_LEN,
    )

    remaining = [r for r in store.all_rows() if r["scheme"] == "md5"]
    print(f"Remaining raw-MD5 accounts: {len(remaining)}")
    if args.dry_run:
        for r in remaining[:10]:
            print(f"  would wrap {r['username']}")
        if len(remaining) > 10:
            print(f"  ... and {len(remaining) - 10} more")
        return

    for r in remaining:
        store.wrap_in_argon2(r["username"], ph.hash(r["hash"]))

    counts = store.counts()
    print("Done. Scheme counts now:", counts)
    if counts.get("md5", 0) == 0:
        print("No raw MD5 hashes remain in the database.")


if __name__ == "__main__":
    main()

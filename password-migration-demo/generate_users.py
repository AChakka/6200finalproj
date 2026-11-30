"""Generate the synthetic legacy user table (all unsalted MD5).

Weak passwords are drawn with reuse from a common-password pool, so some
accounts share a password and therefore share an MD5 digest. Strong passwords
are random. The plaintexts are written to plaintexts.json, which stands in for
the users and is never read by the cracking demo.
"""

import argparse
import hashlib
import json
import random
import secrets
import string

import config
from store import Store


COMMON_POOL = [
    "123456", "password", "123456789", "qwerty", "abc123", "football",
    "monkey", "letmein", "111111", "iloveyou", "sunshine", "passw0rd",
    "shadow", "123123", "superman", "michael", "hello", "welcome",
    "admin", "princess", "starwars", "freedom", "mustang", "password1",
    "qwerty123", "soccer", "batman", "dragon", "master", "baseball",
]


def md5_hex(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def strong_password():
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_"
    return "".join(secrets.choice(alphabet) for _ in range(16))


def build(group_number, num_users, seed=1337):
    rng = random.Random(seed)
    profile = group_number % 4
    weak_fraction = config.WEAK_FRACTION_BY_PROFILE[profile]

    store = Store(config.DB_PATH)
    store.reset()

    plaintexts = {}
    weak_count = 0
    for i in range(num_users):
        username = f"user{i:04d}"
        if rng.random() < weak_fraction:
            password = rng.choice(COMMON_POOL)
            weak_count += 1
            force_reset = 1   # known-weak password: must reset on next login
        else:
            password = strong_password()
            force_reset = 0
        plaintexts[username] = password
        store.add_user(username, "md5", md5_hex(password), force_reset=force_reset)

    with open("plaintexts.json", "w", encoding="utf-8") as fh:
        json.dump(plaintexts, fh, indent=2)

    distinct_hashes = len({md5_hex(p) for p in plaintexts.values()})

    print("=" * 62)
    print(" Synthetic legacy user table generated (all unsalted MD5)")
    print("=" * 62)
    print(f" Group number ...... {group_number}  ->  profile {profile} (mod 4)")
    print(f" Weak fraction ..... {weak_fraction:.0%}")
    print(f" Users ............. {num_users}")
    print(f" Weak passwords .... {weak_count}")
    print(f" Strong passwords .. {num_users - weak_count}")
    print(f" Flagged to reset .. {weak_count}  (known-weak: reset on next login)")
    print(f" Distinct MD5s ..... {distinct_hashes}  "
          f"(< {num_users}: reused passwords collide under unsalted MD5)")
    print(f" DB file ........... {config.DB_PATH}")
    print()


def main():
    ap = argparse.ArgumentParser(description="Generate the legacy MD5 user table")
    ap.add_argument("--group", type=int, default=config.GROUP_NUMBER)
    ap.add_argument("--users", type=int, default=config.NUM_USERS)
    ap.add_argument("--seed", type=int, default=1337)
    args = ap.parse_args()
    build(args.group, args.users, args.seed)


if __name__ == "__main__":
    main()

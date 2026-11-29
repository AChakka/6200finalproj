"""Offline dictionary attack against the stored hashes, before vs after migration.

The attacker has only the stolen hashes and wordlist.txt; it never reads
plaintexts.json. MD5 is unsalted so one digest per guess is tested against
every account. Argon2id has a per-user salt, so each guess costs a full
evaluation per account.
"""

import argparse
import hashlib
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError

import config
from store import Store


def load_wordlist(path=config.WORDLIST_PATH):
    with open(path, "r", encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip()]


def _md5_hex(s):
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def crack_md5(rows, wordlist):
    md5_rows = [r for r in rows if r["scheme"] == "md5"]
    if not md5_rows:
        return {}, {"accounts": 0}

    by_hash = {}
    for r in md5_rows:
        by_hash.setdefault(r["hash"], []).append(r["username"])

    cracked = {}
    start = time.perf_counter()
    guesses = 0
    for word in wordlist:
        guesses += 1
        digest = _md5_hex(word)
        if digest in by_hash:
            for user in by_hash[digest]:
                cracked.setdefault(user, word)
    elapsed = time.perf_counter() - start

    rate = guesses / elapsed if elapsed > 0 else float("inf")
    stats = {
        "accounts": len(md5_rows),
        "cracked": len(cracked),
        "guesses": guesses,
        "elapsed": elapsed,
        "rate": rate,
    }
    return cracked, stats


def crack_argon2(rows, wordlist, budget_seconds, ph):
    target_rows = [r for r in rows if r["scheme"] in ("argon2id", "argon2wrap")]
    if not target_rows:
        return {}, {"accounts": 0}

    cracked = {}
    start = time.perf_counter()
    guesses = 0
    stopped_early = False
    for r in target_rows:
        if r["username"] in cracked:
            continue
        for word in wordlist:
            if time.perf_counter() - start > budget_seconds:
                stopped_early = True
                break
            guesses += 1
            candidate = _md5_hex(word) if r["scheme"] == "argon2wrap" else word
            try:
                ph.verify(r["hash"], candidate)
                cracked[r["username"]] = word
                break
            except (VerifyMismatchError, InvalidHashError):
                continue
        if stopped_early:
            break

    elapsed = time.perf_counter() - start
    rate = guesses / elapsed if elapsed > 0 else 0.0
    full_work = len(target_rows) * len(wordlist)
    projected = full_work / rate if rate > 0 else float("inf")
    stats = {
        "accounts": len(target_rows),
        "cracked": len(cracked),
        "guesses": guesses,
        "elapsed": elapsed,
        "rate": rate,
        "budget": budget_seconds,
        "stopped_early": stopped_early,
        "projected_full_sweep": projected,
        "full_work": full_work,
    }
    return cracked, stats


def fmt_seconds(s):
    if s == float("inf"):
        return "effectively never"
    for unit, size in (("days", 86400), ("hours", 3600), ("minutes", 60)):
        if s >= size:
            return f"{s / size:.1f} {unit}"
    return f"{s:.2f} seconds"


def report(rows, wordlist, budget_seconds, ph):
    print("=" * 62)
    print(f" OFFLINE DICTIONARY ATTACK  (slice of {len(rows)} accounts,"
          f" {len(wordlist)}-word list)")
    print("=" * 62)

    md5_rows = [r for r in rows if r["scheme"] == "md5"]
    migrated_rows = [r for r in rows if r["scheme"] in ("argon2id", "argon2wrap")]

    if md5_rows:
        cracked, st = crack_md5(rows, wordlist)
        print("\n-- BEFORE: unsalted MD5 ----------------------------------")
        print(f"   accounts on MD5 ....... {st['accounts']}")
        print(f"   cracked ............... {st['cracked']}  "
              f"({st['cracked'] / st['accounts']:.0%} of the slice)")
        print(f"   wordlist pass ......... {st['elapsed'] * 1000:.1f} ms")
        print(f"   guess rate ............ {st['rate']:,.0f} MD5/sec (single CPU core)")
        if cracked:
            sample = list(cracked.items())[:5]
            print("   sample recoveries ....", ", ".join(
                f"{u}={pw}" for u, pw in sample))

    if migrated_rows:
        cracked, st = crack_argon2(rows, wordlist, budget_seconds, ph)
        print("\n-- AFTER: Argon2id (per-user salt) -----------------------")
        print(f"   accounts migrated ..... {st['accounts']}")
        print(f"   attack budget ......... {st['budget']:.0f} s of real time")
        print(f"   guesses completed ..... {st['guesses']} "
              f"(vs {st['full_work']} needed for a full sweep)")
        print(f"   cracked ............... {st['cracked']}")
        print(f"   guess rate ............ {st['rate']:,.1f} Argon2id/sec "
              f"(single CPU core)")
        print(f"   projected full sweep .. {fmt_seconds(st['projected_full_sweep'])}")

    print()


def main():
    ap = argparse.ArgumentParser(description="Offline cracking demo (before/after)")
    ap.add_argument("--slice", type=int, default=10)
    ap.add_argument("--budget", type=float, default=10.0)
    args = ap.parse_args()

    store = Store(config.DB_PATH)
    rows = store.slice(args.slice)
    wordlist = load_wordlist()
    ph = PasswordHasher(
        time_cost=config.ARGON2_TIME_COST,
        memory_cost=config.ARGON2_MEMORY_COST,
        parallelism=config.ARGON2_PARALLELISM,
        hash_len=config.ARGON2_HASH_LEN,
        salt_len=config.ARGON2_SALT_LEN,
    )
    report(rows, wordlist, args.budget, ph)


if __name__ == "__main__":
    main()

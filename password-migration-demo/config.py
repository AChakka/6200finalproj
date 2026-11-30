"""Configuration for the password migration demo."""

# Group seed. The weak/strong password mix is picked by GROUP_NUMBER % 4.
# Group 4 -> 4 % 4 = 0 -> 70% weak. Override with --group on the generator.
GROUP_NUMBER = 4

WEAK_FRACTION_BY_PROFILE = {
    0: 0.70,
    1: 0.50,
    2: 0.85,
    3: 0.30,
}

NUM_USERS = 200

# Argon2id parameters (OWASP Password Storage Cheat Sheet baseline).
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 64 * 1024  # KiB
ARGON2_PARALLELISM = 2
ARGON2_HASH_LEN = 32
ARGON2_SALT_LEN = 16

# Online login defenses. We use escalating backoff rather than a hard lock. A
# fixed lock stops guessing but lets an attacker lock a victim out on purpose,
# which is itself a denial of service (CWE-645). With backoff the delay grows
# per failure, is capped, and resets on a correct login, so a real user is
# never shut out while an online attacker is still slowed down.
FAIL_THRESHOLD = 3            # first few misses are free, for ordinary typos
BACKOFF_BASE_SECONDS = 1      # delay after the threshold; doubles each failure
BACKOFF_CAP_SECONDS = 30      # the delay never grows past this
MAX_REQUESTS_PER_IP = 20      # per-IP request cap within the window below
IP_WINDOW_SECONDS = 60

# Reset policy. We do not force a reset on everyone. Accounts whose password is
# on a known-weak or breached list are flagged, and must choose a new password
# on their next login. Everyone else is migrated silently with no reset.

DB_PATH = "users.db"
WORDLIST_PATH = "wordlist.txt"

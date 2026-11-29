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

# Online login defenses. These do nothing against offline cracking of a
# stolen database; the migration itself is what protects the hashes at rest.
MAX_FAILS_PER_ACCOUNT = 5
ACCOUNT_LOCK_SECONDS = 300
MAX_REQUESTS_PER_IP = 20
IP_WINDOW_SECONDS = 60

DB_PATH = "users.db"
WORDLIST_PATH = "wordlist.txt"

"""Login service: verification, rehash-on-login, lockout and rate limiting."""

import hashlib
import hmac
import time
from collections import deque, defaultdict

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError

import config
from store import Store


class LoginResult:
    OK = "ok"
    MIGRATED = "ok_migrated"
    BAD_PASSWORD = "bad_password"
    NO_SUCH_USER = "no_such_user"
    ACCOUNT_LOCKED = "account_locked"
    RATE_LIMITED = "rate_limited"


def _md5_hex(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()


class LoginService:
    def __init__(self, store):
        self.store = store
        self.ph = PasswordHasher(
            time_cost=config.ARGON2_TIME_COST,
            memory_cost=config.ARGON2_MEMORY_COST,
            parallelism=config.ARGON2_PARALLELISM,
            hash_len=config.ARGON2_HASH_LEN,
            salt_len=config.ARGON2_SALT_LEN,
        )
        self._ip_hits = defaultdict(deque)

    def _rate_limited(self, ip):
        now = time.time()
        hits = self._ip_hits[ip]
        while hits and now - hits[0] > config.IP_WINDOW_SECONDS:
            hits.popleft()
        if len(hits) >= config.MAX_REQUESTS_PER_IP:
            return True
        hits.append(now)
        return False

    def login(self, username, password, ip="127.0.0.1"):
        if self._rate_limited(ip):
            return LoginResult.RATE_LIMITED

        row = self.store.get(username)
        if row is None:
            # Hash anyway so timing does not reveal whether the account exists.
            self.ph.hash(password)
            return LoginResult.NO_SUCH_USER

        if row["locked_until"] and time.time() < row["locked_until"]:
            return LoginResult.ACCOUNT_LOCKED

        if row["scheme"] == "md5":
            return self._login_md5(row, password)
        if row["scheme"] == "argon2wrap":
            return self._login_wrap(row, password)
        return self._login_argon2(row, password)

    def _login_md5(self, row, password):
        if hmac.compare_digest(_md5_hex(password), row["hash"]):
            new_hash = self.ph.hash(password)
            self.store.migrate_to_argon2(row["username"], new_hash)
            return LoginResult.MIGRATED
        return self._register_failure(row)

    def _login_argon2(self, row, password):
        try:
            self.ph.verify(row["hash"], password)
        except (VerifyMismatchError, InvalidHashError):
            return self._register_failure(row)
        try:
            if self.ph.check_needs_rehash(row["hash"]):
                self.store.replace_argon2_hash(row["username"], self.ph.hash(password))
        except InvalidHashError:
            pass
        self.store.clear_failures(row["username"])
        return LoginResult.OK

    def _login_wrap(self, row, password):
        # Stored value is argon2id(md5_hex(password)); verify against the digest.
        try:
            self.ph.verify(row["hash"], _md5_hex(password))
        except (VerifyMismatchError, InvalidHashError):
            return self._register_failure(row)
        # Password is now known, so store a clean argon2id(password).
        self.store.migrate_to_argon2(row["username"], self.ph.hash(password))
        return LoginResult.MIGRATED

    def _register_failure(self, row):
        fails = row["failed_attempts"] + 1
        locked_until = 0.0
        if fails >= config.MAX_FAILS_PER_ACCOUNT:
            locked_until = time.time() + config.ACCOUNT_LOCK_SECONDS
        self.store.record_failure(row["username"], fails, locked_until)
        return LoginResult.ACCOUNT_LOCKED if locked_until else LoginResult.BAD_PASSWORD

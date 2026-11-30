"""SQLite-backed user store. Each row records which scheme protects it:
md5 (legacy hex digest) or argon2id / argon2wrap (argon2-cffi encoded string).
"""

import sqlite3
import time
from contextlib import contextmanager


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username        TEXT PRIMARY KEY,
    scheme          TEXT NOT NULL,
    hash            TEXT NOT NULL,
    created_at      REAL NOT NULL,
    migrated_at     REAL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    retry_after     REAL NOT NULL DEFAULT 0,
    force_reset     INTEGER NOT NULL DEFAULT 0
);
"""


class Store:
    def __init__(self, path):
        self.path = path
        self._init()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init(self):
        with self._conn() as c:
            c.executescript(SCHEMA)

    def reset(self):
        with self._conn() as c:
            c.execute("DROP TABLE IF EXISTS users")
            c.executescript(SCHEMA)

    def add_user(self, username, scheme, hash_value, force_reset=0):
        with self._conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO users "
                "(username, scheme, hash, created_at, force_reset) VALUES (?,?,?,?,?)",
                (username, scheme, hash_value, time.time(), int(force_reset)),
            )

    def get(self, username):
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            return dict(row) if row else None

    def all_rows(self):
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM users ORDER BY username")]

    def slice(self, n):
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM users ORDER BY username LIMIT ?", (n,))]

    def counts(self):
        with self._conn() as c:
            rows = c.execute(
                "SELECT scheme, COUNT(*) AS n FROM users GROUP BY scheme"
            ).fetchall()
            return {r["scheme"]: r["n"] for r in rows}

    def migrate_to_argon2(self, username, argon2_hash):
        # Single UPDATE so the old value is overwritten atomically on success.
        with self._conn() as c:
            c.execute(
                "UPDATE users "
                "SET scheme='argon2id', hash=?, migrated_at=?, "
                "    failed_attempts=0, retry_after=0 "
                "WHERE username=?",
                (argon2_hash, time.time(), username),
            )

    def replace_argon2_hash(self, username, argon2_hash):
        with self._conn() as c:
            c.execute("UPDATE users SET hash=? WHERE username=?",
                      (argon2_hash, username))

    def wrap_in_argon2(self, username, wrapped_hash):
        # Wrap an MD5 record as argon2id(md5_hex) without knowing the password.
        with self._conn() as c:
            c.execute(
                "UPDATE users SET scheme='argon2wrap', hash=?, migrated_at=? "
                "WHERE username=? AND scheme='md5'",
                (wrapped_hash, time.time(), username),
            )

    def record_failure(self, username, failed_attempts, retry_after):
        with self._conn() as c:
            c.execute(
                "UPDATE users SET failed_attempts=?, retry_after=? WHERE username=?",
                (failed_attempts, retry_after, username),
            )

    def clear_failures(self, username):
        with self._conn() as c:
            c.execute(
                "UPDATE users SET failed_attempts=0, retry_after=0 WHERE username=?",
                (username,),
            )

    def reset_password(self, username, argon2_hash):
        # Used when a flagged account chooses a new password; clears the flag.
        with self._conn() as c:
            c.execute(
                "UPDATE users SET scheme='argon2id', hash=?, migrated_at=?, "
                "    force_reset=0, failed_attempts=0, retry_after=0 "
                "WHERE username=?",
                (argon2_hash, time.time(), username),
            )

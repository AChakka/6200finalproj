# Password Storage Migration Demo — Group 4 (Topic #6)

Ehigie Aliu-Otokiti · Adithya Chakka · Poorva Khare

A runnable demo of migrating a login system from **unsalted MD5** to
**Argon2id** *while it stays in service*, without forcing every user to reset
their password at once. Everything is Python; the only third-party dependency
is `argon2-cffi`.

---

## 0. Quick start (no setup — this folder is self-contained)

This folder ships with a bundled Python runtime (`python-runtime.zip`), so you
can run it on Windows **without installing anything**. Just double-click:

- **`run-web-demo.bat`** — starts the web UI and opens your browser at
  `http://127.0.0.1:5000` (login page, admin dashboard, cracking view).
- **`run-console-demo.bat`** — runs the full console narrative end to end.

On the very first run the `.bat` extracts `python-runtime.zip` into a
`python-runtime\` folder (one-time, ~a few seconds). Close the window or press
Ctrl+C to stop the web server.

> The bundled runtime is a convenience for a machine where you can't install
> Python. On any normal machine, skip it and use the standard setup below.

## 1. Setup (standard — any machine with Python)

```powershell
pip install -r requirements.txt
```

(That installs `argon2-cffi` and `Flask`. Python 3.9+; standard CPython, not a
FIPS build.)

## 2. One-command demo

```powershell
python demo.py
```

This runs the whole arc end to end:

1. **Generate** a 200-user legacy table, all unsalted MD5. The weak/strong mix
   is set by the group seed (see §5).
2. **Attack a slice offline — BEFORE.** Weak passwords fall in milliseconds.
3. **Users log in → rehash-on-login.** Each correct login verifies the MD5
   once, then atomically replaces it with Argon2id and discards the MD5.
4. **Attack the same slice — AFTER.** Now salted Argon2id, it resists the same
   budget; a full sweep projects to minutes/hours on one core.
5. **Online defenses:** per-account lockout and per-IP rate limiting on the
   login page.
6. **Close the window:** wrap any leftover MD5 (users who never logged in) so
   no raw MD5 remains.

## 3. Run the pieces individually

```powershell
python generate_users.py            # build the legacy MD5 table (+ plaintexts.json)
python crack_demo.py --slice 10     # offline attack on the current DB slice
python inspect_tool.py random       # TA picks a record: show its state
python inspect_tool.py login user0007        # live login + migration
python inspect_tool.py login user0007 --wrong # wrong-password behavior
python migrate_inactive.py          # wrap all leftover MD5 records
```

## 4. Files

| File | Role |
|------|------|
| `config.py` | Group seed, Argon2id params, lockout/rate-limit settings |
| `store.py` | SQLite user DB; atomic `migrate_to_argon2`, `wrap_in_argon2` |
| `generate_users.py` | Synthetic legacy table + ground-truth `plaintexts.json` |
| `auth.py` | Login service: verify, **rehash-on-login**, lockout, rate limit |
| `crack_demo.py` | Offline dictionary attack, before vs. after |
| `migrate_inactive.py` | Inactive-user handling (wrap MD5 inside Argon2id) |
| `inspect_tool.py` | **Live-artifact tool** for the TA |
| `demo.py` | The whole narrative in one run |
| `wordlist.txt` | Attacker dictionary |

`users.db` and `plaintexts.json` are generated. `plaintexts.json` stands in
for the users themselves (used to simulate logins and by the inspection tool);
**the cracking demo never reads it** — it only has the stolen hashes and the
wordlist.

---

## 5. Group personalization seed

The starting password distribution is derived from
`(group registration order number) mod 4` (`config.GROUP_NUMBER`, default 4):

| profile (`group % 4`) | weak fraction |
|---|---|
| 0 | 70% |
| 1 | 50% |
| 2 | 85% |
| 3 | 30% |

Group 4 → `4 % 4 = 0` → **70% weak**, a highly crackable starting profile.
Override with `python generate_users.py --group N` if your registration order
differs.

Because weak passwords are **reused**, their unsalted MD5s collide — the
generator reports how many *distinct* hashes exist (fewer than the user count).
That collision is exactly what a rainbow table exploits.

---

## 6. Threat model (what a DB thief gains, mid-migration)

| State | What the attacker gets from a stolen DB |
|---|---|
| **Before** (all MD5) | Unsalted, GPU-fast. Weak/reused passwords crack almost instantly; one guess is tested against every account at once. |
| **Mid-migration** | Migrated accounts are salted Argon2id (safe). Accounts that **haven't logged in yet** are still raw MD5 and fully exposed. This window is the riskiest moment. |
| **After** (all Argon2id, incl. wrapped) | Every record is salted and slow. The same attack becomes impractical even on weak passwords. |

**Rehash-on-login** shrinks the exposed set with every login. The
**inactive-user wrap** (`migrate_inactive.py`) closes the window for everyone
else: `Argon2id(md5_hex(password))` removes the last fast hashes without
knowing any password; the wrapper is peeled to a clean `Argon2id(password)` the
next time that user logs in.

Online lockout + rate limiting only slow **online** guessing against the login
page. They do nothing against **offline** cracking of a stolen DB — which is
why migrating the storage itself is the real fix. The demo states this
explicitly in Step 5.

---

## 7. Defense-time runbook (for the live artifact requirement)

1. `python demo.py` — show the before/after crack and the live migrations.
2. TA picks any record:
   - `python inspect_tool.py show user0123` — shows **still-MD5** vs
     **migrated** vs **wrapped**.
   - `python inspect_tool.py login user0123` — demonstrates the correct
     login-time behavior for that state (migrates it live if it was MD5).
   - `python inspect_tool.py login user0123 --wrong` — shows rejection /
     lockout.

---

## Notes / honesty

- The cracking attack is a **single-core CPU** reference. A real GPU does
  MD5 at tens of billions/sec — which only *widens* the gap, since it barely
  moves Argon2id. The point is the *ratio*, not the absolute numbers on your
  laptop.
- "AFTER" does not claim **zero** cracks: a weak password in the wordlist can
  still fall to Argon2id eventually. The demo shows that within the same
  real-time budget almost none do, and reports the projected full-sweep time.
- Argon2id parameters are in `config.py` (OWASP baseline: t=3, 64 MiB, p=2).
  Raise them and the "AFTER" attack gets even slower; `check_needs_rehash`
  upgrades existing records transparently on login.

"""Web UI for the password migration demo (login, admin, offline-crack view)."""

import json
import os

from flask import Flask, request, redirect, url_for, render_template_string
from argon2 import PasswordHasher

import config
import generate_users
import crack_demo
from store import Store
from auth import LoginService, LoginResult

app = Flask(__name__)
store = Store(config.DB_PATH)
svc = LoginService(store)


def load_plaintexts():
    try:
        with open("plaintexts.json", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}


BASE = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Password Migration Demo - Group 4</title>
<style>
  :root { --bg:#0f1221; --card:#1a1f38; --ink:#e8ebff; --muted:#9aa3c7;
          --md5:#ff5c7a; --argon:#39d98a; --wrap:#f4b740; --accent:#6c8cff;
          --line:#2a3156; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:"Segoe UI",system-ui,sans-serif;
         background:var(--bg); color:var(--ink); }
  header { background:#141833; border-bottom:1px solid var(--line);
           padding:14px 22px; display:flex; align-items:center; gap:20px; }
  header b { font-size:16px; }
  nav a { color:var(--muted); text-decoration:none; margin-right:16px;
          font-size:14px; }
  nav a:hover { color:var(--ink); }
  main { max-width:960px; margin:26px auto; padding:0 18px; }
  .card { background:var(--card); border:1px solid var(--line);
          border-radius:12px; padding:20px 22px; margin-bottom:20px; }
  h1 { font-size:20px; margin:0 0 4px; }
  h2 { font-size:15px; color:var(--muted); font-weight:600;
       text-transform:uppercase; letter-spacing:.06em; margin:0 0 14px; }
  .muted { color:var(--muted); font-size:13px; }
  label { display:block; font-size:13px; color:var(--muted); margin:10px 0 4px; }
  input[type=text], input[type=password] {
     width:100%; padding:10px 12px; border-radius:8px; border:1px solid var(--line);
     background:#0d1026; color:var(--ink); font-size:14px; }
  button { margin-top:14px; background:var(--accent); color:#fff; border:0;
           padding:10px 18px; border-radius:8px; font-size:14px; cursor:pointer; }
  button.ghost { background:transparent; border:1px solid var(--line);
                 color:var(--ink); }
  .row { display:flex; gap:14px; flex-wrap:wrap; }
  .stat { flex:1; min-width:120px; background:#0d1026; border:1px solid var(--line);
          border-radius:10px; padding:14px 16px; }
  .stat .n { font-size:26px; font-weight:700; }
  .stat .l { font-size:12px; color:var(--muted); }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); }
  th { color:var(--muted); font-weight:600; }
  code { font-family:Consolas,monospace; }
  .badge { padding:2px 9px; border-radius:20px; font-size:12px; font-weight:600; }
  .b-md5 { background:rgba(255,92,122,.16); color:var(--md5); }
  .b-argon2id { background:rgba(57,217,138,.16); color:var(--argon); }
  .b-argon2wrap { background:rgba(244,183,64,.16); color:var(--wrap); }
  .alert { border-radius:10px; padding:12px 16px; margin-bottom:16px; font-size:14px; }
  .ok { background:rgba(57,217,138,.12); border:1px solid var(--argon); }
  .bad { background:rgba(255,92,122,.12); border:1px solid var(--md5); }
  .warn { background:rgba(244,183,64,.12); border:1px solid var(--wrap); }
  .arrow { color:var(--accent); font-weight:700; }
  a.user { color:var(--accent); text-decoration:none; }
</style>
</head>
<body>
<header>
  <b>Password Migration Demo</b>
  <nav>
    <a href="{{ url_for('login') }}">Login</a>
    <a href="{{ url_for('admin') }}">Admin / DB state</a>
    <a href="{{ url_for('crack') }}">Cracking demo</a>
  </nav>
  <span class="muted" style="margin-left:auto">Group 4 &middot; Topic #6</span>
</header>
<main>{{ body|safe }}</main>
</body></html>
"""


def page(body):
    # body is final HTML; BASE still needs Jinja for the nav url_for() calls.
    return render_template_string(BASE, body=body)


def badge(scheme):
    return f'<span class="badge b-{scheme}">{scheme}</span>'


def reset_card(username):
    return f"""
    <div class="alert warn">This password is on a known-weak list, so you must
       choose a new one before continuing. Normal accounts never see this step.</div>
    <div class="card">
      <h1>Choose a new password</h1>
      <p class="muted">Signed in as {username}. The account has already been
         migrated to Argon2id; this reset is the targeted part of our policy.</p>
      <form method="post" action="{url_for('reset')}">
        <input type="hidden" name="username" value="{username}">
        <label>New password</label>
        <input type="password" name="newpw">
        <button type="submit">Set new password</button>
      </form>
    </div>
    """


@app.route("/")
def index():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    alert = ""
    prefill = request.args.get("u", "")
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        before = store.get(username)
        before_scheme = before["scheme"] if before else "(no such user)"
        result = svc.login(username, password, ip=request.remote_addr or "127.0.0.1")
        after = store.get(username)
        after_scheme = after["scheme"] if after else before_scheme

        if result == LoginResult.MIGRATED:
            alert = (f'<div class="alert ok"><b>Login OK.</b> This record '
                     f'was <b>{before_scheme}</b> and was rehashed '
                     f'<span class="arrow">&rarr;</span> <b>{after_scheme}</b> '
                     f'on this login.</div>')
        elif result == LoginResult.OK:
            alert = ('<div class="alert ok"><b>Login OK.</b> Record was '
                     'already Argon2id; verified normally.</div>')
        elif result == LoginResult.BAD_PASSWORD:
            alert = '<div class="alert bad">Wrong password.</div>'
        elif result == LoginResult.THROTTLED:
            alert = ('<div class="alert warn">Too many tries. Wait a few seconds '
                     'and try again; the delay grows but is capped and clears on '
                     'a correct login.</div>')
        elif result == LoginResult.RATE_LIMITED:
            alert = ('<div class="alert warn">Rate limited: too many requests '
                     'from this IP.</div>')
        else:
            alert = '<div class="alert bad">No such user.</div>'
        prefill = username
        if result in (LoginResult.OK, LoginResult.MIGRATED) and svc.reset_required(username):
            return page(reset_card(username))

    body = f"""
    {alert}
    <div class="card">
      <h1>Sign in</h1>
      <p class="muted">A correct login against a legacy MD5 record migrates it
         to Argon2id on the spot. Grab a username and password from the
         <a class="user" href="{url_for('admin')}">Admin page</a>.</p>
      <form method="post">
        <label>Username</label>
        <input type="text" name="username" value="{prefill}" autofocus>
        <label>Password</label>
        <input type="password" name="password">
        <button type="submit">Log in</button>
      </form>
    </div>
    """
    return page(body)


@app.route("/reset", methods=["POST"])
def reset():
    username = request.form.get("username", "")
    newpw = request.form.get("newpw", "")
    if username and newpw:
        svc.reset_password(username, newpw)
    body = (f'<div class="alert ok">Password updated for {username}. The '
            f'known-weak flag is cleared.</div>'
            f'<div class="card"><h1>Done</h1>'
            f'<p class="muted">Back to the <a class="user" href="{url_for("login")}">login</a> '
            f'or the <a class="user" href="{url_for("admin")}">admin page</a>.</p></div>')
    return page(body)


@app.route("/admin")
def admin():
    rows = store.all_rows()
    counts = store.counts()
    plaintexts = load_plaintexts()
    total = len(rows)
    md5n = counts.get("md5", 0)
    argon = counts.get("argon2id", 0)
    wrapn = counts.get("argon2wrap", 0)

    trs = []
    for r in rows[:120]:
        u = r["username"]
        pw = plaintexts.get(u, "")
        trs.append(
            f"<tr><td><a class='user' href='{url_for('user', username=u)}'>{u}</a></td>"
            f"<td>{badge(r['scheme'])}</td>"
            f"<td><code>{(r['hash'][:28] + '...') if len(r['hash'])>31 else r['hash']}</code></td>"
            f"<td class='muted'><code>{pw}</code></td></tr>"
        )
    note = ("" if total else
            "<div class='alert warn'>No users yet &mdash; generate a table below.</div>")

    body = f"""
    {note}
    <div class="card">
      <h1>Database state</h1>
      <p class="muted">What an attacker would steal right now. Mid-migration,
         MD5 and Argon2id records coexist.</p>
      <div class="row" style="margin-top:8px">
        <div class="stat"><div class="n">{total}</div><div class="l">accounts</div></div>
        <div class="stat"><div class="n" style="color:var(--md5)">{md5n}</div><div class="l">unsalted MD5 (exposed)</div></div>
        <div class="stat"><div class="n" style="color:var(--argon)">{argon}</div><div class="l">Argon2id (migrated)</div></div>
        <div class="stat"><div class="n" style="color:var(--wrap)">{wrapn}</div><div class="l">Argon2id-wrapped</div></div>
      </div>
      <div class="row" style="margin-top:16px">
        <form method="post" action="{url_for('generate')}">
          <input type="hidden" name="group" value="{config.GROUP_NUMBER}">
          <button type="submit">Generate fresh MD5 table</button>
        </form>
        <form method="post" action="{url_for('wrap')}">
          <button class="ghost" type="submit">Wrap leftover MD5 (close window)</button>
        </form>
      </div>
    </div>
    <div class="card">
      <h2>Accounts (first 120)</h2>
      <table>
        <tr><th>User</th><th>Scheme</th><th>Stored hash</th><th>Known password (demo)</th></tr>
        {''.join(trs)}
      </table>
    </div>
    """
    return page(body)


@app.route("/admin/generate", methods=["POST"])
def generate():
    group = int(request.form.get("group", config.GROUP_NUMBER))
    generate_users.build(group, config.NUM_USERS)
    return redirect(url_for("admin"))


@app.route("/admin/wrap", methods=["POST"])
def wrap():
    ph = svc.ph
    for r in store.all_rows():
        if r["scheme"] == "md5":
            store.wrap_in_argon2(r["username"], ph.hash(r["hash"]))
    return redirect(url_for("admin"))


@app.route("/admin/user/<username>")
def user(username):
    r = store.get(username)
    if r is None:
        return page("<div class='alert bad'>No such user.</div>")
    labels = {
        "md5": ("bad", "LEGACY &mdash; unsalted MD5, vulnerable to offline cracking"),
        "argon2id": ("ok", "MIGRATED &mdash; native Argon2id, per-user salt"),
        "argon2wrap": ("warn", "WRAPPED &mdash; Argon2id over the old MD5 digest"),
    }
    cls, desc = labels.get(r["scheme"], ("warn", r["scheme"]))
    pw = load_plaintexts().get(username, "")
    body = f"""
    <div class="card">
      <h1>Record: {username}</h1>
      <div class="alert {cls}">{badge(r['scheme'])} &nbsp; {desc}</div>
      <table>
        <tr><th>Stored hash</th><td><code>{r['hash']}</code></td></tr>
        <tr><th>Migrated at</th><td class="muted">{r['migrated_at'] or '(never)'}</td></tr>
        <tr><th>Failed attempts</th><td>{r['failed_attempts']}</td></tr>
        <tr><th>Reset required</th><td>{'yes, known-weak password' if r['force_reset'] else 'no'}</td></tr>
        <tr><th>Known password (demo)</th><td><code>{pw}</code></td></tr>
      </table>
      <form method="get" action="{url_for('login')}" style="margin-top:8px">
        <input type="hidden" name="u" value="{username}">
        <button type="submit">Go to login prefilled as {username}</button>
      </form>
    </div>
    """
    return page(body)


@app.route("/crack")
def crack():
    n = int(request.args.get("slice", 10))
    budget = float(request.args.get("budget", 5))
    rows = store.slice(n)
    wordlist = crack_demo.load_wordlist()
    ph = svc.ph

    sections = []
    md5_rows = [r for r in rows if r["scheme"] == "md5"]
    migrated = [r for r in rows if r["scheme"] in ("argon2id", "argon2wrap")]

    if md5_rows:
        cracked, st = crack_demo.crack_md5(rows, wordlist)
        samples = ", ".join(f"{u}={pw}" for u, pw in list(cracked.items())[:6])
        sections.append(f"""
        <div class="card">
          <h2 style="color:var(--md5)">BEFORE &mdash; unsalted MD5</h2>
          <div class="row">
            <div class="stat"><div class="n">{st['cracked']}/{st['accounts']}</div><div class="l">cracked</div></div>
            <div class="stat"><div class="n">{st['elapsed']*1000:.1f} ms</div><div class="l">full wordlist pass</div></div>
            <div class="stat"><div class="n">{st['rate']:,.0f}</div><div class="l">MD5 / sec (1 CPU core)</div></div>
          </div>
          <p class="muted" style="margin-top:12px">One guess is tested against every account at once (no salt).
             Recovered: <code>{samples}</code></p>
        </div>""")

    if migrated:
        cracked, st = crack_demo.crack_argon2(rows, wordlist, budget, ph)
        proj = crack_demo.fmt_seconds(st["projected_full_sweep"])
        sections.append(f"""
        <div class="card">
          <h2 style="color:var(--argon)">AFTER &mdash; Argon2id (per-user salt)</h2>
          <div class="row">
            <div class="stat"><div class="n">{st['cracked']}</div><div class="l">cracked in {st['budget']:.0f}s budget</div></div>
            <div class="stat"><div class="n">{st['rate']:,.1f}</div><div class="l">Argon2id / sec (1 CPU core)</div></div>
            <div class="stat"><div class="n">{proj}</div><div class="l">projected full sweep</div></div>
          </div>
          <p class="muted" style="margin-top:12px">Salt forces one evaluation per account &mdash; no shared work.
             Same attack, ~{st['rate'] and (1368000/st['rate']):,.0f}x slower per guess than MD5.</p>
        </div>""")

    if not sections:
        sections.append("<div class='alert warn'>No accounts yet &mdash; generate a table first.</div>")

    controls = f"""
    <div class="card">
      <h1>Offline cracking demo</h1>
      <p class="muted">Attacker has the stolen hashes and a wordlist (never the plaintexts).
         Attacking the first {n} accounts.</p>
      <form method="get" class="row" style="align-items:end">
        <div style="flex:1"><label>Slice size</label><input type="text" name="slice" value="{n}"></div>
        <div style="flex:1"><label>Argon2 budget (s)</label><input type="text" name="budget" value="{budget:.0f}"></div>
        <button type="submit">Run attack</button>
      </form>
    </div>
    """
    return page(controls + "".join(sections))


if __name__ == "__main__":
    if not os.path.exists(config.DB_PATH) or not store.all_rows():
        generate_users.build(config.GROUP_NUMBER, config.NUM_USERS)
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)

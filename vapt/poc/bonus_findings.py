"""Bonus findings: defects that remain even with SECURE_MODE=1.

    python poc/bonus_findings.py

Starts the REMEDIATED app on a separate port and checks, over HTTP and on the
local demo database, the issues outside the 10 tracked findings:

  B01  CWE-256  Passwords stored and compared in clear text
  B02  CWE-209  Parser/driver exception text echoed to the client
  B03  CWE-693  No HTTP security headers on any response
  B04  CWE-200  Anonymous index discloses the security mode and module list

Exit code 0 means every bonus finding was reproduced (they are still open).
Secret values are never printed: only lengths and booleans.
"""
import os
import secrets
import sqlite3
import subprocess
import sys
import time

import requests

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 5055
BASE = f"http://127.0.0.1:{PORT}"
HEADERS = ("Content-Security-Policy", "X-Content-Type-Options",
           "X-Frame-Options", "Strict-Transport-Security")
SERVER = ("from app import create_app; "
          f"create_app().run(host='127.0.0.1', port={PORT})")


def wait_up(timeout=15):
    for _ in range(timeout * 10):
        try:
            if requests.get(BASE + "/", timeout=1).ok:
                return True
        except requests.RequestException:
            time.sleep(0.1)
    return False


def b01_cleartext_passwords() -> bool:
    conn = sqlite3.connect(os.path.join(REPO, "app.db"))
    try:
        rows = conn.execute("SELECT username, password FROM users").fetchall()
    finally:
        conn.close()
    # A hash (bcrypt/argon2/pbkdf2) has a recognisable prefix and fixed length.
    hashed = [p for _, p in rows if p.startswith(("$2", "$argon2", "pbkdf2:", "scrypt:"))]
    print(f"[B01] users={len(rows)} hashed={len(hashed)} "
          f"password lengths={[len(p) for _, p in rows]}")
    # The remediated login still authenticates by direct string equality.
    r = requests.post(BASE + "/api/login", json={"username": rows[0][0], "password": rows[0][1]},
                      timeout=5)
    print(f"[B01] login with the stored column value -> {r.status_code}")
    ok = not hashed and r.status_code == 200
    print(f"[B01] RESULT: {'OPEN - clear-text storage' if ok else 'not reproduced'}")
    return ok


def b02_verbose_errors() -> bool:
    r = requests.post(BASE + "/api/import", data=b"<unclosed>",
                      headers={"Content-Type": "application/xml"}, timeout=5)
    error = r.json().get("error", "")
    print(f"[B02] POST /api/import malformed XML -> {r.status_code} error={error!r}")
    ok = r.status_code == 400 and ("Error" in error or "line" in error)
    print(f"[B02] RESULT: {'OPEN - internal exception echoed' if ok else 'not reproduced'}")
    return ok


def b03_missing_headers() -> bool:
    r = requests.get(BASE + "/", timeout=5)
    missing = [h for h in HEADERS if h not in r.headers]
    print(f"[B03] GET / missing headers: {missing}")
    ok = len(missing) == len(HEADERS)
    print(f"[B03] RESULT: {'OPEN - no security headers' if ok else 'not reproduced'}")
    return ok


def b04_index_disclosure() -> bool:
    body = requests.get(BASE + "/", timeout=5).json()
    print(f"[B04] GET / (no auth) keys={sorted(body)} findings_listed={len(body.get('findings', []))}")
    ok = "secure_mode" in body and bool(body.get("findings"))
    print(f"[B04] RESULT: {'OPEN - mode and module map disclosed' if ok else 'not reproduced'}")
    return ok


def main():
    env = dict(os.environ, SECURE_MODE="1", PYTHONPATH=REPO,
               JWT_SECRET=secrets.token_urlsafe(32))
    server = subprocess.Popen([sys.executable, "-c", SERVER], cwd=REPO, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_up():
            print("server did not start")
            return 1
        print("=" * 70)
        print("Bonus findings against the REMEDIATED app (SECURE_MODE=1)")
        print("=" * 70)
        results = {}
        for name, check in (("B01", b01_cleartext_passwords), ("B02", b02_verbose_errors),
                            ("B03", b03_missing_headers), ("B04", b04_index_disclosure)):
            print("-" * 70)
            results[name] = check()
        print("=" * 70)
        for name, ok in results.items():
            print(f"  {name}: {'REPRODUCED' if ok else 'NOT REPRODUCED'}")
        print(f"  total reproduced: {sum(results.values())}/{len(results)}")
        return 0 if all(results.values()) else 2
    finally:
        server.terminate()
        server.wait(timeout=5)


if __name__ == "__main__":
    sys.exit(main())

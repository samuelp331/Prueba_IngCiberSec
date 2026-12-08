"""PoC V08 - PII in logs (CWE-359 / Ley 1581). Personal data lands in app.log."""
import os
import sys

import requests

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:5000")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = os.path.join(REPO, "evidence", "app.log")

PII = {"name": "Carlos Ruiz", "email": "carlos.ruiz@example.co",
       "cedula": "1098765432", "message": "mi clave es Hola#2024"}


def run(base: str = BASE) -> bool:
    print(f"[V08] POST /api/support with PII: {PII}")
    requests.post(f"{base}/api/support", json=PII, timeout=5)
    with open(LOG, encoding="utf-8") as fh:
        tail = fh.readlines()[-5:]
    relevant = [ln.strip() for ln in tail if "support" in ln or "notify" in ln]
    print("[V08] log lines written:")
    for ln in relevant:
        print("   ", ln)
    leaked = any(PII["cedula"] in ln or PII["email"] in ln for ln in relevant)
    print(f"[V08] RESULT: {'VULNERABLE - PII in clear text' if leaked else 'redacted'}")
    return leaked


if __name__ == "__main__":
    sys.exit(0 if run() else 1)

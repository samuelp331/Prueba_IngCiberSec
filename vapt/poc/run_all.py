"""Launch the VULNERABLE app and run every PoC against it over HTTP.

    python poc/run_all.py

Produces a transcript on stdout (captured into evidence/poc_vulnerable.txt).
"""
import importlib
import os
import subprocess
import sys
import time

import requests

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "http://127.0.0.1:5000"
POCS = [f"v{n:02d}" for n in range(1, 11)]
MODULES = {
    "v01": "poc.v01_sqli", "v02": "poc.v02_jwt", "v03": "poc.v03_ssrf",
    "v04": "poc.v04_xxe", "v05": "poc.v05_mass_assignment",
    "v06": "poc.v06_path_traversal", "v07": "poc.v07_rate_limit",
    "v08": "poc.v08_pii_logging", "v09": "poc.v09_idor",
    "v10": "poc.v10_hardcoded_creds",
}


def wait_up(timeout=15):
    for _ in range(timeout * 10):
        try:
            if requests.get(BASE + "/", timeout=1).ok:
                return True
        except Exception:
            time.sleep(0.1)
    return False


def main():
    env = dict(os.environ, SECURE_MODE="0", PYTHONPATH=REPO)
    server = subprocess.Popen([sys.executable, "run.py"], cwd=REPO, env=env,
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    try:
        if not wait_up():
            print("server did not start")
            return 1
        print("=" * 70)
        print("VAPT PoC run against VULNERABLE app (SECURE_MODE=0)")
        print("=" * 70)
        results = {}
        for key in POCS:
            mod = importlib.import_module(MODULES[key])
            print("-" * 70)
            try:
                results[key] = bool(mod.run(BASE))
            except Exception as exc:  # noqa: BLE001
                print(f"[{key}] ERROR: {exc}")
                results[key] = False
        print("=" * 70)
        print("SUMMARY (True = vulnerability confirmed/exploited)")
        for key in POCS:
            print(f"  {key}: {'EXPLOITED' if results[key] else 'FAILED'}")
        exploited = sum(results.values())
        print(f"  total exploited: {exploited}/10")
        return 0 if exploited == 10 else 2
    finally:
        server.terminate()
        server.wait(timeout=5)


if __name__ == "__main__":
    sys.exit(main())

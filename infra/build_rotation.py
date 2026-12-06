"""Build the real Lambda artifact; requires network only for pinned packages and AWS CA."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "infra/.build"


def main():
    target = BUILD / "rotation"
    target.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                    "--only-binary=:all:", "--no-compile", "--upgrade", "--target", str(target),
                    "-r", str(ROOT / "infra/rotation-requirements.txt")], check=True)
    ca_url = "https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem"
    ca = urllib.request.urlopen(ca_url, timeout=60).read()
    if b"BEGIN CERTIFICATE" not in ca:
        raise ValueError("Invalid AWS CA bundle")
    (target / "rds-ca.pem").write_bytes(ca)
    (target / "rotation.py").write_bytes((ROOT / "modules/security-baseline/rotation/rotation.py").read_bytes())
    with zipfile.ZipFile(BUILD / "rotation.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(target.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                info = zipfile.ZipInfo(path.relative_to(target).as_posix(), (2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, path.read_bytes())
    (BUILD / "rotation-build.json").write_text(json.dumps({
        "ca_source": ca_url, "ca_sha256": hashlib.sha256(ca).hexdigest(),
        "zip_sha256": hashlib.sha256((BUILD / "rotation.zip").read_bytes()).hexdigest()
    }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

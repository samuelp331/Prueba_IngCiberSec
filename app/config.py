"""Application configuration.

This module intentionally contains the V10 (CWE-798) finding: hardcoded
credentials committed to source control. The ``SECURE`` flag switches the
whole application between the vulnerable implementation (for the PoCs) and
the remediated one (for the validation tests).
"""
import os
import secrets as _secrets

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES_DIR = os.path.join(BASE_DIR, "files")
DB_PATH = os.path.join(BASE_DIR, "app.db")
LOG_PATH = os.path.join(BASE_DIR, "evidence", "app.log")

# ---------------------------------------------------------------------------
# V10 — Hardcoded Credentials (CWE-798)  [VULNERABLE]
# These values are the "secret in source" evidence. An attacker who reads the
# repository can forge valid HS256 JWTs (see V02) and reach cloud resources.
# ---------------------------------------------------------------------------
HARDCODED_JWT_SECRET = "sup3r-s3cr3t-jwt-key-DO-NOT-SHARE"          # noqa: S105
HARDCODED_ADMIN_PASSWORD = "S3cr3t-Admin!"                         # noqa: S105
HARDCODED_AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"              # noqa: S105
HARDCODED_AWS_SECRET_ACCESS_KEY = (
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"                     # noqa: S105
)


def secure_mode() -> bool:
    return os.environ.get("SECURE_MODE", "0") == "1"


class Config:
    SECURE = secure_mode()

    if SECURE:
        # V10 remediation: load from environment / secrets manager. No secret
        # is ever read from source. A random per-process value is used only as
        # a last resort so the demo still boots without a configured vault.
        JWT_SECRET = os.environ.get("JWT_SECRET") or _secrets.token_urlsafe(48)
        AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID")
        AWS_SECRET_ACCESS_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY")
    else:
        JWT_SECRET = HARDCODED_JWT_SECRET
        AWS_ACCESS_KEY_ID = HARDCODED_AWS_ACCESS_KEY_ID
        AWS_SECRET_ACCESS_KEY = HARDCODED_AWS_SECRET_ACCESS_KEY

    # V07 remediation parameters.
    LOGIN_MAX_ATTEMPTS = 5
    LOGIN_WINDOW_SECONDS = 300

"""V10 — Use of Hardcoded Credentials (CWE-798).

GET /api/integration/status

Vulnerable: the service uses credentials baked into app/config.py. Anyone
with read access to the repo gets them. The malicious-use PoC reads the
hardcoded JWT secret from source and forges a valid admin token (see V02);
this endpoint shows the hardcoded AWS key is live in the running service.

Secure: credentials are loaded from environment / secrets manager; if none
is configured the integration reports "not configured" instead of shipping
a secret in the binary.
"""
from flask import Blueprint, jsonify

from ..config import Config

bp = Blueprint("v10_hardcoded_creds", __name__)


def _mask(value: str | None) -> str | None:
    if not value:
        return None
    return value[:4] + "..." + value[-4:] if len(value) > 8 else "****"


@bp.get("/api/integration/status")
def integration_status():
    key_id = Config.AWS_ACCESS_KEY_ID
    if Config.SECURE and not key_id:
        return jsonify(provider="s3", configured=False,
                       source="environment")
    return jsonify(
        provider="s3",
        configured=bool(key_id),
        access_key_id=_mask(key_id),
        source="environment" if Config.SECURE else "hardcoded-in-source",
    )

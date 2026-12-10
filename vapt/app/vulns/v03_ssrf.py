"""V03 — Server-Side Request Forgery (CWE-918).

GET /api/fetch?url=<url>   -> server fetches the URL and returns the body
GET /internal/metadata     -> simulates a cloud metadata / internal service

Vulnerable: the server fetches any URL supplied by the client, so it can be
pointed at loopback/link-local/internal addresses (e.g. the cloud metadata
service 169.254.169.254). Secure: the URL is validated and any host that
resolves to a private/loopback/link-local/reserved address is rejected.
"""
import requests
from flask import Blueprint, jsonify, request

from ..config import Config
from ..security import is_safe_url

bp = Blueprint("v03_ssrf", __name__)


@bp.get("/internal/metadata")
def internal_metadata():
    # Stand-in for 169.254.169.254/latest/meta-data/iam/security-credentials.
    return jsonify(
        role="fleet-ecs-task",
        AccessKeyId="ASIAINTERNALONLYKEY",
        SecretAccessKey="internal-only-secret-should-never-leak",
        Token="internal-session-token",
    )


@bp.get("/api/fetch")
def fetch_url():
    url = request.args.get("url", "")
    if not url:
        return jsonify(error="url parameter required"), 400
    if Config.SECURE:
        ok, reason = is_safe_url(url)
        if not ok:
            return jsonify(error=f"blocked by SSRF guard: {reason}"), 400
    try:
        resp = requests.get(url, timeout=3, allow_redirects=False)
        return jsonify(status=resp.status_code, body=resp.text[:2000])
    except Exception as exc:  # noqa: BLE001
        return jsonify(error=str(exc)), 400

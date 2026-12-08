"""V07 — Missing Rate Limiting on login (CWE-307).

POST /api/login   body: {"username": ..., "password": ...}

Vulnerable: unlimited attempts, enabling brute force / credential stuffing.
Secure: per (ip, username) counter locks out after LOGIN_MAX_ATTEMPTS failures
within LOGIN_WINDOW_SECONDS.

This endpoint also issues the JWT consumed by V02 and logs the attempt,
feeding the V08 PII-logging finding.
"""
import logging
import time

from flask import Blueprint, jsonify, request

from ..config import Config
from ..database import get_db
from ..security import make_token

bp = Blueprint("v07_rate_limit", __name__)
logger = logging.getLogger("fleetsec")

# In-memory attempt log: {(ip, username): [timestamps]}
_ATTEMPTS: dict[tuple[str, str], list[float]] = {}


def _rate_limited(ip: str, username: str) -> bool:
    now = time.time()
    window = Config.LOGIN_WINDOW_SECONDS
    key = (ip, username)
    recent = [t for t in _ATTEMPTS.get(key, []) if now - t < window]
    _ATTEMPTS[key] = recent
    return len(recent) >= Config.LOGIN_MAX_ATTEMPTS


def _record_failure(ip: str, username: str) -> None:
    _ATTEMPTS.setdefault((ip, username), []).append(time.time())


@bp.post("/api/login")
def login():
    body = request.get_json(silent=True) or {}
    username = body.get("username", "")
    password = body.get("password", "")
    ip = request.remote_addr or "?"

    # V08: this logs the submitted credentials + client IP.
    logger.info("login attempt ip=%s payload=%s", ip, body)

    if Config.SECURE and _rate_limited(ip, username):
        return jsonify(error="too many attempts, try later"), 429

    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()

    if row is None or row["password"] != password:
        if Config.SECURE:
            _record_failure(ip, username)
        return jsonify(error="invalid credentials"), 401

    if Config.SECURE:
        _ATTEMPTS.pop((ip, username), None)
    return jsonify(token=make_token(row), role=row["role"])

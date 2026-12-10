"""Security helpers shared by the vulnerability modules.

Each helper ships a *vulnerable* and a *secure* variant so the remediation
for V02 (JWT), V03 (SSRF) and V08 (PII logging) lives next to the flaw.
"""
import ipaddress
import logging
import re
import socket
import time
from functools import wraps
from urllib.parse import urlparse

import jwt
from flask import g, jsonify, request

from .config import Config
from .database import get_db

# ---------------------------------------------------------------------------
# JWT  (V02 — Broken Auth / alg:none, CWE-345)
# ---------------------------------------------------------------------------
JWT_ALG = "HS256"


def make_token(user) -> str:
    payload = {
        "sub": str(user["id"]),
        "username": user["username"],
        "role": user["role"],
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
    }
    return jwt.encode(payload, Config.JWT_SECRET, algorithm=JWT_ALG)


def verify_token_vulnerable(token: str) -> dict:
    """VULNERABLE: trusts the ``alg`` declared by the client.

    When the client sends ``alg: none`` the signature is not checked at all,
    so anyone can forge a token for any user/role.
    """
    header = jwt.get_unverified_header(token)
    alg = (header.get("alg") or "").lower()
    if alg == "none":
        return jwt.decode(token, options={"verify_signature": False},
                          algorithms=["none"])
    return jwt.decode(token, Config.JWT_SECRET, algorithms=[header.get("alg")])


def verify_token_secure(token: str) -> dict:
    """SECURE: pin the algorithm server-side and always verify the signature."""
    return jwt.decode(token, Config.JWT_SECRET, algorithms=[JWT_ALG])


def verify_token(token: str) -> dict:
    if Config.SECURE:
        return verify_token_secure(token)
    return verify_token_vulnerable(token)


def _bearer() -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    return None


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = _bearer()
        if not token:
            return jsonify(error="missing bearer token"), 401
        try:
            claims = verify_token(token)
        except Exception as exc:  # noqa: BLE001 - surface any jwt error as 401
            return jsonify(error=f"invalid token: {exc}"), 401
        conn = get_db()
        row = conn.execute(
            "SELECT * FROM users WHERE id = ?", (claims.get("sub"),)
        ).fetchone()
        conn.close()
        if row is None:
            return jsonify(error="unknown subject"), 401
        g.user = dict(row)
        g.claims = claims
        return fn(*args, **kwargs)

    return wrapper


# ---------------------------------------------------------------------------
# SSRF guard  (V03 — CWE-918)
# ---------------------------------------------------------------------------
def is_safe_url(url: str) -> tuple[bool, str]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"scheme '{parsed.scheme}' not allowed"
    host = parsed.hostname
    if not host:
        return False, "missing host"
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        return False, f"resolution failed: {exc}"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast):
            return False, f"resolves to blocked address {ip}"
    return True, "ok"


# ---------------------------------------------------------------------------
# PII redaction for logs  (V08 — CWE-359 / Ley 1581)
# ---------------------------------------------------------------------------
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_CEDULA = re.compile(r"\b\d{8,11}\b")
_SECRET_KV = re.compile(
    r'(?i)(password|clave|contrase[nñ]a|pwd|secret|token)'
    r'(["\']?\s*[:=]\s*["\']?)([^"\'\s,}]+)'
)


def redact_pii(text: str) -> str:
    text = _JWT.sub("[REDACTED-JWT]", text)
    text = _EMAIL.sub("[REDACTED-EMAIL]", text)
    text = _SECRET_KV.sub(r"\1\2[REDACTED]", text)
    text = _CEDULA.sub("[REDACTED-ID]", text)
    return text


class PIIRedactor(logging.Filter):
    """SECURE: redacts PII from every log record, at every level/handler."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_pii(record.getMessage())
        record.args = ()
        return True

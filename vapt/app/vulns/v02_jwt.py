"""V02 — Broken Authentication / JWT alg:none (CWE-345).

GET /api/me      -> identity from the bearer token
GET /api/admin   -> admin-only resource

Vulnerable: the token verifier trusts the ``alg`` header, so a token signed
with ``alg: none`` (no signature) is accepted and an attacker can forge any
identity/role. Secure: the algorithm is pinned to HS256 server-side.
"""
from flask import Blueprint, g, jsonify

from ..security import require_auth

bp = Blueprint("v02_jwt", __name__)


@bp.get("/api/me")
@require_auth
def me():
    return jsonify(id=g.user["id"], username=g.user["username"],
                   role=g.user["role"])


@bp.get("/api/admin")
@require_auth
def admin_only():
    if g.claims.get("role") != "admin":
        return jsonify(error="forbidden: admin role required"), 403
    return jsonify(message="welcome admin", secret="fleet master config")

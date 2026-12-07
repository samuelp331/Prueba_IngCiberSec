"""V05 — Mass Assignment (CWE-915).

POST /api/profile   (auth required)   body: JSON of fields to update

Vulnerable: every key in the body is written to the user row, so a client
can set ``role=admin`` and escalate. Secure: only an explicit allowlist of
fields (username, email) is accepted.
"""
from flask import Blueprint, g, jsonify, request

from ..config import Config
from ..database import get_db
from ..security import require_auth

bp = Blueprint("v05_mass_assignment", __name__)

ALLOWED_FIELDS = {"username", "email"}
UPDATABLE_COLUMNS = {"username", "email", "password", "cedula", "role"}


@bp.post("/api/profile")
@require_auth
def update_profile():
    body = request.get_json(silent=True) or {}
    if Config.SECURE:
        # SECURE: ignore anything outside the allowlist.
        fields = {k: v for k, v in body.items() if k in ALLOWED_FIELDS}
    else:
        # VULNERABLE: trust every client-supplied field (incl. role).
        fields = {k: v for k, v in body.items() if k in UPDATABLE_COLUMNS}
    if not fields:
        return jsonify(error="no updatable fields"), 400

    conn = get_db()
    try:
        assignments = ", ".join(f"{k} = ?" for k in fields)
        conn.execute(
            f"UPDATE users SET {assignments} WHERE id = ?",
            (*fields.values(), g.user["id"]),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id, username, email, role FROM users WHERE id = ?",
            (g.user["id"],),
        ).fetchone()
        return jsonify(updated=dict(row))
    finally:
        conn.close()

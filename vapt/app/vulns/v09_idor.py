"""V09 — Insecure Direct Object Reference (CWE-639).

GET /api/orders/<order_id>   (auth required)

Vulnerable: any authenticated user can read any order by changing the id.
Secure: the order must belong to the authenticated user.
"""
from flask import Blueprint, g, jsonify

from ..config import Config
from ..database import get_db
from ..security import require_auth

bp = Blueprint("v09_idor", __name__)


@bp.get("/api/orders/<int:order_id>")
@require_auth
def get_order(order_id: int):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM orders WHERE id = ?", (order_id,)
    ).fetchone()
    conn.close()
    if row is None:
        return jsonify(error="not found"), 404

    # SECURE: enforce ownership before returning the object.
    if Config.SECURE and row["user_id"] != g.user["id"] \
            and g.user["role"] != "admin":
        return jsonify(error="forbidden: not your order"), 403

    return jsonify(order=dict(row))

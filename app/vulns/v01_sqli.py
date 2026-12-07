"""V01 — SQL Injection (CWE-89).

GET /api/products/search?q=<term>

Vulnerable: the search term is concatenated into the SQL string, so a
UNION-based payload extracts the users table (incl. credentials).
Secure: parameterized query; the term is always treated as data.
"""
from flask import Blueprint, jsonify, request

from ..config import Config
from ..database import get_db

bp = Blueprint("v01_sqli", __name__)


@bp.get("/api/products/search")
def search_products():
    q = request.args.get("q", "")
    conn = get_db()
    try:
        if Config.SECURE:
            # SECURE: bound parameter, no string building.
            rows = conn.execute(
                "SELECT id, name, price FROM products WHERE name LIKE ?",
                (f"%{q}%",),
            ).fetchall()
        else:
            # VULNERABLE: term concatenated straight into the query.
            sql = (
                "SELECT id, name, price FROM products "
                f"WHERE name LIKE '%{q}%'"
            )
            rows = conn.execute(sql).fetchall()
        return jsonify(results=[dict(r) for r in rows])
    except Exception as exc:  # noqa: BLE001 - echo SQL errors in demo
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()

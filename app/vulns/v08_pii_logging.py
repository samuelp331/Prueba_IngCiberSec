"""V08 — Logging of PII in clear text (CWE-359 / Ley 1581).

POST /api/support   body: {"name","email","cedula","message"}

Vulnerable: the handler logs the full payload, so personal data (email,
cédula, etc.) lands in the log file in clear text. Secure: the same log
line is written, but the PIIRedactor filter (installed on every handler in
SECURE mode by the app factory) redacts PII at all levels.
"""
import logging

from flask import Blueprint, jsonify, request

bp = Blueprint("v08_pii_logging", __name__)
logger = logging.getLogger("fleetsec")


@bp.post("/api/support")
def support():
    body = request.get_json(silent=True) or {}
    # Same call in both modes; the difference is whether the redactor filter
    # is attached to the log handlers (see app/__init__.py).
    logger.info("support ticket received: %s", body)
    logger.warning("notify agent about ticket from %s", body.get("email"))
    return jsonify(status="received")

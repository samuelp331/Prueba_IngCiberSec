"""V06 — Path Traversal (CWE-22).

GET /api/download?file=<name>

Vulnerable: the filename is joined to the downloads directory without
checks, so ``../../etc/passwd`` escapes it. Secure: the resolved path must
stay inside the downloads directory.
"""
import os

from flask import Blueprint, Response, jsonify, request

from ..config import FILES_DIR, Config

bp = Blueprint("v06_path_traversal", __name__)


@bp.get("/api/download")
def download():
    name = request.args.get("file", "")
    if not name:
        return jsonify(error="file parameter required"), 400

    if Config.SECURE:
        # SECURE: resolve and confirm the path stays within FILES_DIR.
        base = os.path.realpath(FILES_DIR)
        target = os.path.realpath(os.path.join(base, name))
        if not (target == base or target.startswith(base + os.sep)):
            return jsonify(error="path traversal blocked"), 400
    else:
        # VULNERABLE: naive join, caller controls the whole path.
        target = os.path.join(FILES_DIR, name)

    if not os.path.isfile(target):
        return jsonify(error="not found"), 404
    with open(target, "rb") as fh:
        return Response(fh.read(), mimetype="text/plain")

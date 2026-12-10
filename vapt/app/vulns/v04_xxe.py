"""V04 — XML External Entity (CWE-611).

POST /api/import   (Content-Type: application/xml)

Vulnerable: the XML parser resolves external entities and loads the DTD, so
a document with a SYSTEM entity can read local files. Secure: parsing uses
defusedxml, which forbids DTDs / external entities.
"""
from flask import Blueprint, Response, jsonify, request
from lxml import etree

from ..config import Config

bp = Blueprint("v04_xxe", __name__)


def _text_of(root) -> str:
    return (root.text or "").strip()


@bp.post("/api/import")
def import_xml():
    data = request.get_data()
    if not data:
        return jsonify(error="xml body required"), 400
    try:
        if Config.SECURE:
            # SECURE: defusedxml forbids DTDs and external entities.
            from defusedxml.ElementTree import fromstring as safe_fromstring
            root = safe_fromstring(data)
            return jsonify(parsed=_text_of(root))
        # VULNERABLE: entities resolved, DTD loaded, local files reachable.
        parser = etree.XMLParser(
            resolve_entities=True, load_dtd=True, no_network=False
        )
        root = etree.fromstring(data, parser=parser)
        return jsonify(parsed=_text_of(root))
    except Exception as exc:  # noqa: BLE001
        return jsonify(error=type(exc).__name__ + ": " + str(exc)), 400

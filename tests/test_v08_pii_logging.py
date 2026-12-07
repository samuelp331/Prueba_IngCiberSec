"""V08 remediation: PII redaction filter on every log handler."""
import os

from app.config import LOG_PATH
from app.security import redact_pii

PII = {"name": "Carlos Ruiz", "email": "carlos.ruiz@example.co",
       "cedula": "1098765432", "message": "mi password es Hola#2024"}


def test_redactor_strips_all_pii_types():
    sample = ("email=carlos.ruiz@example.co cedula=1098765432 "
              "password=Hola#2024 token=eyJhbGciOiJ.eyJzdWIiOiIz.sig")
    out = redact_pii(sample)
    assert "carlos.ruiz@example.co" not in out
    assert "1098765432" not in out
    assert "Hola#2024" not in out
    assert "eyJhbGciOiJ" not in out
    assert "[REDACTED" in out


def test_support_endpoint_does_not_write_clear_pii(client):
    pos = os.path.getsize(LOG_PATH)
    r = client.post("/api/support", json=PII)
    assert r.status_code == 200
    with open(LOG_PATH, "rb") as fh:
        fh.seek(pos)
        appended = fh.read().decode("utf-8", "replace")
    assert PII["cedula"] not in appended
    assert PII["email"] not in appended
    assert "[REDACTED" in appended

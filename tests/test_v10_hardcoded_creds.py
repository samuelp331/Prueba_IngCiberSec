"""V10 remediation: secrets loaded from env; the leaked secret is powerless."""
import jwt

from app.config import Config, HARDCODED_JWT_SECRET


def test_config_does_not_use_hardcoded_secret_in_secure_mode():
    assert Config.SECURE is True
    assert Config.JWT_SECRET != HARDCODED_JWT_SECRET


def test_token_forged_with_leaked_secret_is_rejected(client):
    # Attacker uses the secret still committed in source...
    token = jwt.encode({"sub": "3", "role": "admin"},
                       HARDCODED_JWT_SECRET, algorithm="HS256")
    r = client.get("/api/admin", headers={"Authorization": f"Bearer {token}"})
    # ...but the running secret comes from the environment, so it fails.
    assert r.status_code == 401


def test_integration_reads_from_environment(client):
    r = client.get("/api/integration/status")
    assert r.status_code == 200
    assert r.get_json()["source"] == "environment"

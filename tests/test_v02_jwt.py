"""V02 remediation: algorithm pinned to HS256, signature always verified."""
import base64
import json


def _b64(obj):
    return base64.urlsafe_b64encode(
        json.dumps(obj).encode()).rstrip(b"=").decode()


def forge_alg_none(role="admin"):
    return f'{_b64({"alg": "none", "typ": "JWT"})}.{_b64({"sub": "3", "role": role})}.'


def test_alg_none_token_is_rejected(client):
    token = forge_alg_none()
    r = client.get("/api/admin", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


def test_legitimate_admin_token_works(client, admin_token):
    r = client.get("/api/admin",
                   headers={"Authorization": f"Bearer {admin_token}"})
    assert r.status_code == 200
    assert r.get_json()["message"] == "welcome admin"


def test_legitimate_user_cannot_reach_admin(client, alice_token):
    r = client.get("/api/admin",
                   headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code == 403

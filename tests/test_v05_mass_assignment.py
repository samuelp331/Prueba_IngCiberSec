"""V05 remediation: server-side allowlist of updatable fields."""


def _me(client, token):
    return client.get("/api/me",
                      headers={"Authorization": f"Bearer {token}"}).get_json()


def test_role_escalation_is_ignored(client, alice_token):
    h = {"Authorization": f"Bearer {alice_token}"}
    r = client.post("/api/profile", headers=h, json={"role": "admin"})
    # role is not in the allowlist -> nothing to update.
    assert r.status_code == 400
    assert _me(client, alice_token)["role"] == "user"


def test_allowlisted_field_updates(client, alice_token):
    h = {"Authorization": f"Bearer {alice_token}"}
    r = client.post("/api/profile", headers=h,
                    json={"email": "alice.new@fleetsec.co", "role": "admin"})
    assert r.status_code == 200
    body = r.get_json()["updated"]
    assert body["email"] == "alice.new@fleetsec.co"  # allowed field applied
    assert body["role"] == "user"                      # role ignored

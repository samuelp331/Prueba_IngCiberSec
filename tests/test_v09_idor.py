"""V09 remediation: ownership check on order lookup."""


def test_cross_user_access_is_blocked(client, alice_token):
    # alice (id 1) tries to read bob's order (id 2).
    r = client.get("/api/orders/2",
                   headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code == 403


def test_owner_access_works(client, alice_token):
    r = client.get("/api/orders/1",
                   headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code == 200
    assert r.get_json()["order"]["user_id"] == 1

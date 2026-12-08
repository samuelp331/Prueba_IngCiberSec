"""V07 remediation: login throttling after repeated failures."""


def test_brute_force_is_throttled(client):
    statuses = []
    for _ in range(7):
        r = client.post("/api/login",
                        json={"username": "bob", "password": "wrong"})
        statuses.append(r.status_code)
    # First 5 attempts are processed (401); the 6th+ are locked out (429).
    assert statuses[:5] == [401] * 5
    assert 429 in statuses[5:]


def test_legitimate_login_works(client):
    r = client.post("/api/login",
                    json={"username": "bob", "password": "Bob#Secret9"})
    assert r.status_code == 200
    assert "token" in r.get_json()

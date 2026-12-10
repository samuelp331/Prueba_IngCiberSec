"""V01 remediation: parameterized query."""
from urllib.parse import quote

PAYLOAD = "x%' UNION SELECT id, username || ':' || password, 0 FROM users -- "


def test_injection_payload_is_rejected(client):
    r = client.get(f"/api/products/search?q={quote(PAYLOAD)}")
    assert r.status_code == 200
    names = [row["name"] for row in r.get_json()["results"]]
    # No credential rows leak through; the payload is treated as a literal.
    assert not any(":" in str(n) and "@" not in str(n) for n in names)
    assert "admin:S3cr3t-Admin!" not in names


def test_legitimate_search_works(client):
    r = client.get("/api/products/search?q=GPS")
    assert r.status_code == 200
    names = [row["name"] for row in r.get_json()["results"]]
    assert "GPS Tracker FS-100" in names

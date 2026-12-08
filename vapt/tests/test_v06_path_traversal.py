"""V06 remediation: resolved path must stay inside the downloads directory."""
from urllib.parse import quote


def test_traversal_is_blocked(client):
    r = client.get(f"/api/download?file={quote('../' * 8 + 'etc/passwd')}")
    assert r.status_code == 400
    assert "root:" not in r.get_data(as_text=True)


def test_legitimate_download_works(client):
    r = client.get("/api/download?file=welcome.txt")
    assert r.status_code == 200
    assert "FleetSec" in r.get_data(as_text=True)

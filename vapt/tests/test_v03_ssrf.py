"""V03 remediation: SSRF guard blocks private/loopback/link-local hosts."""
from urllib.parse import quote

from app.security import is_safe_url


def test_internal_fetch_is_blocked(client):
    url = "http://127.0.0.1:5000/internal/metadata"
    r = client.get(f"/api/fetch?url={quote(url)}")
    assert r.status_code == 400
    assert "SSRF guard" in r.get_json()["error"]


def test_metadata_ip_is_blocked():
    ok, _ = is_safe_url("http://169.254.169.254/latest/meta-data/")
    assert ok is False


def test_file_scheme_is_blocked():
    ok, _ = is_safe_url("file:///etc/passwd")
    assert ok is False


def test_public_host_is_allowed():
    # 93.184.216.34 is a public address; the guard must not block it.
    ok, _ = is_safe_url("http://93.184.216.34/")
    assert ok is True

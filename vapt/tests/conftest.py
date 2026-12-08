"""Pytest fixtures: every test runs against the REMEDIATED app (SECURE_MODE=1)."""
import os

# Must be set before app.config is imported (SECURE is read at import time).
os.environ["SECURE_MODE"] = "1"
os.environ["JWT_SECRET"] = "test-secret-from-env-not-in-source"
os.environ["AWS_ACCESS_KEY_ID"] = ""
os.environ["AWS_SECRET_ACCESS_KEY"] = ""

import pytest  # noqa: E402

from app import create_app  # noqa: E402


@pytest.fixture()
def client():
    app = create_app()  # re-seeds a fresh DB on each test
    app.testing = True
    return app.test_client()


@pytest.fixture(autouse=True)
def _reset_login_attempts():
    # The rate-limit counter is a module global; clear it between tests.
    from app.vulns import v07_rate_limit
    v07_rate_limit._ATTEMPTS.clear()
    yield
    v07_rate_limit._ATTEMPTS.clear()


def _login(client, username, password):
    return client.post("/api/login",
                       json={"username": username, "password": password})


@pytest.fixture()
def alice_token(client):
    return _login(client, "alice", "Alice#2024").get_json()["token"]


@pytest.fixture()
def admin_token(client):
    return _login(client, "admin", "S3cr3t-Admin!").get_json()["token"]

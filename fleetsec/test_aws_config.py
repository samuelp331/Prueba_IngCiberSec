import os
import runpy
import secrets
from unittest.mock import Mock, patch

from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase

from config.aws_health import HealthMiddleware


class AWSConfigurationTests(SimpleTestCase):
    def test_opt_in_postgres_uses_injected_secret_and_verified_tls(self):
        values = {
            "PGDATABASE": "fleetsec", "PGUSER": "fleetsec_app",
            "PGPASSWORD": secrets.token_urlsafe(32), "PGHOST": "example.invalid",
            "PGSSLROOTCERT": "/app/rds-ca.pem",
        }
        with patch.dict(os.environ, values):
            config = runpy.run_module("config.settings_aws")
        database = config["DATABASES"]["default"]
        self.assertEqual(database["ENGINE"], "django.db.backends.postgresql")
        self.assertEqual(database["USER"], "fleetsec_app")
        self.assertEqual(database["OPTIONS"], {"sslmode": "verify-full", "sslrootcert": "/app/rds-ca.pem"})
        self.assertFalse(config["DEBUG"])
        self.assertTrue(config["SECURE_SSL_REDIRECT"])
        self.assertTrue(config["SESSION_COOKIE_SECURE"])

    def test_health_checks_database_without_exposing_errors(self):
        middleware = HealthMiddleware(Mock())
        request = RequestFactory().get("/healthz/", HTTP_HOST="10.42.10.10")
        with patch("config.aws_health.connection") as connection:
            self.assertEqual(middleware(request).status_code, 200)
            connection.cursor.return_value.__enter__.return_value.execute.assert_called_once_with("SELECT 1")
        with patch("config.aws_health.connection") as connection:
            connection.cursor.side_effect = RuntimeError("sensitive diagnostic")
            response = middleware(request)
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.content, b"unavailable")

    def test_other_routes_use_normal_middleware(self):
        response = HttpResponse("downstream")
        downstream = Mock(return_value=response)
        middleware = HealthMiddleware(downstream)
        request = RequestFactory().get("/api/token/")
        self.assertIs(middleware(request), response)
        downstream.assert_called_once_with(request)

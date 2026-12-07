import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security.staging_runner import prepare_environment, verify


class StagingRunnerTests(unittest.TestCase):
    def responses(self):
        return [
            (200, {"status": "ok", "commit": "a" * 40}),
            (401, {}),
            (200, {"access": "test-token"}),
            (200, {"username": "dast-analista", "roles": ["Analista"]}),
            (200, {"count": 3, "results": [{"id": n} for n in range(1, 4)]}),
            (200, {"count": 3, "results": [{"id": n} for n in range(1, 4)]}),
            (200, {"openapi": "3.0.3", "paths": {"/api/incidentes/": {}}}),
        ]

    def test_each_run_has_fresh_database_and_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            one = prepare_environment(directory, "a" * 40)
            two = prepare_environment(directory, "a" * 40)
            self.assertNotEqual(one["STAGING_DB_PATH"], two["STAGING_DB_PATH"])
            self.assertNotEqual(one["STAGING_DAST_PASSWORD"], two["STAGING_DAST_PASSWORD"])
            self.assertTrue(Path(one["STAGING_DB_PATH"]).is_relative_to(directory))
            self.assertFalse(Path(one["STAGING_DB_PATH"]).exists())

    def test_dast_credential_prefers_repository_secret(self):
        with tempfile.TemporaryDirectory() as directory:
            secret = "s" * 40
            values = prepare_environment(directory, "a" * 40, secret)
            self.assertEqual((values["STAGING_DAST_PASSWORD"], values["STAGING_DAST_CREDENTIAL_SOURCE"]), (secret, "github-secret"))
            fallback = prepare_environment(directory, "a" * 40, "")
            self.assertEqual(fallback["STAGING_DAST_CREDENTIAL_SOURCE"], "ephemeral")
            self.assertGreaterEqual(len(fallback["STAGING_DAST_PASSWORD"]), 32)
            for invalid in ("short", "x" * 40 + "\n"):
                with self.assertRaises(ValueError):
                    prepare_environment(directory, "a" * 40, invalid)

    def test_verification_produces_sanitized_evidence(self):
        with patch("security.staging_runner.request_json", side_effect=self.responses()):
            result = verify("http://127.0.0.1:8000", "a" * 40, "dast-analista", "unused")
        self.assertEqual(result["status"], "ready")
        self.assertNotIn("test-token", str(result))
        self.assertNotIn("unused", str(result))

    def test_mismatched_revision_anonymous_access_and_wrong_role_fail(self):
        for index, replacement in (
            (0, (200, {"status": "ok", "commit": "b" * 40})),
            (1, (200, {})),
            (2, (401, {})),
            (3, (200, {"username": "dast-analista", "roles": ["Lector"]})),
            (4, (200, {"count": 0, "results": []})),
            (6, (200, {"paths": {}})),
        ):
            with self.subTest(index=index):
                responses = self.responses()
                responses[index] = replacement
                with patch("security.staging_runner.request_json", side_effect=responses):
                    with self.assertRaises(ValueError):
                        verify("http://127.0.0.1:8000", "a" * 40, "dast-analista", "unused")

    def test_unavailable_staging_fails(self):
        with patch("security.staging_runner.request_json", return_value=(503, {})):
            with self.assertRaisesRegex(ValueError, "saludable"):
                verify("http://127.0.0.1:8000", "a" * 40, "dast-analista", "unused", wait_seconds=0)

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from security.staging_runner import authenticate, mask_token
from security.zap_runner import run_scan


class DastAuthenticationTests(unittest.TestCase):
    def test_masks_both_tokens_before_checking_identity(self):
        events = []

        def request(base, path, **kwargs):
            events.append((path, kwargs))
            if path == "/api/token/":
                return 200, {"access": "access-example", "refresh": "refresh-example"}
            if "token" not in kwargs:
                return 401, {}
            self.assertEqual(kwargs["token"], "access-example")
            self.assertIn("::add-mask::access-example", events)
            self.assertIn("::add-mask::refresh-example", events)
            return 200, {"username": "dast-analista", "roles": ["Analista"]}

        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), \
                patch("security.staging_runner.request_json", side_effect=request), \
                patch("builtins.print", side_effect=lambda text, **kwargs: events.append(text)):
            token = authenticate("http://127.0.0.1:8000", "dast-analista", "unused")
        self.assertEqual(token, "access-example")
        self.assertEqual(events[0], ("/api/me/", {}))

    def test_refresh_token_is_returned_only_on_request(self):
        responses = [(401, {}), (200, {"access": "access-example", "refresh": "refresh-example"}),
                     (200, {"username": "dast-analista", "roles": ["Analista"]})]
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}),                 patch("security.staging_runner.request_json", side_effect=list(responses)):
            self.assertEqual(authenticate("http://127.0.0.1:8000", "dast-analista", "unused", include_refresh=True),
                             ("access-example", "refresh-example"))
        missing = [responses[0], (200, {"access": "access-example"}), responses[2]]
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}),                 patch("security.staging_runner.request_json", side_effect=missing):
            with self.assertRaises(ValueError):
                authenticate("http://127.0.0.1:8000", "dast-analista", "unused", include_refresh=True)

    def test_anonymous_access_failure_stops_before_login(self):
        for status in (200, 302, 403, 500):
            with self.subTest(status=status), \
                    patch("security.staging_runner.request_json", return_value=(status, {})) as request:
                with self.assertRaises(ValueError):
                    authenticate("http://127.0.0.1:8000", "dast-analista", "unused")
                self.assertEqual(request.call_count, 1)

    def test_login_and_identity_failures_are_rejected(self):
        cases = [
            [(401, {}), (401, {})],
            [(401, {}), (200, {})],
            [(401, {}), (200, {"access": 123})],
            [(401, {}), (200, {"access": "example"}), (401, {})],
            [(401, {}), (200, {"access": "example"}), (200, {"username": "other", "roles": ["Analista"]})],
            [(401, {}), (200, {"access": "example"}), (200, {"username": "dast-analista", "roles": ["Lector"]})],
        ]
        for responses in cases:
            with self.subTest(responses=responses), \
                    patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}), \
                    patch("security.staging_runner.request_json", side_effect=responses):
                with self.assertRaises(ValueError):
                    authenticate("http://127.0.0.1:8000", "dast-analista", "unused")

    def test_mask_does_not_print_tokens_locally_and_escapes_commands(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}), patch("builtins.print") as output:
            mask_token("example")
            output.assert_not_called()
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), patch("builtins.print") as output:
            mask_token("example%\r\nvalue")
            output.assert_called_once_with("::add-mask::example%25%0D%0Avalue", flush=True)

    def test_failed_preparation_never_starts_docker_and_returns_failure(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ, {"STAGING_URL": "http://127.0.0.1:8000", "STAGING_COMMIT": "a" * 40}), \
                patch("security.zap_runner.ROOT", Path(directory)), \
                patch("security.zap_runner.prepare", side_effect=ValueError("private-detail")), \
                patch("security.zap_runner.subprocess.run") as docker, patch("builtins.print"):
            self.assertEqual(run_scan(), 1)
            docker.assert_not_called()
            result = json.loads((Path(directory) / "reports/dast.json").read_text())
            self.assertFalse(result["complete"])
            self.assertFalse(result["passed"])
            self.assertNotIn("private-detail", json.dumps(result))
            coverage = json.loads((Path(directory) / "reports/coverage.json").read_text())
            self.assertFalse(coverage["passed"])
            self.assertFalse(coverage["evidence_valid"])

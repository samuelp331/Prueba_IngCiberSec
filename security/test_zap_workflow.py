import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

from security.zap.gate import check
from security.zap_policy import evaluate
from security.zap_runner import run_scan

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:8000"


class DastWorkflowTests(unittest.TestCase):
    def test_exact_79_rejects_and_80_without_high_passes(self):
        schema = {"paths": {f"/api/items/{n}/": {"get": {"responses": {"200": {}}}} for n in range(100)}}
        entries = [{"request": {"method": "GET", "url": BASE + path,
                               "headers": [{"name": "Authorization", "value": "Bearer test"}]},
                    "response": {"status": 200}} for path in schema["paths"]]
        for count in (79, 80):
            result = evaluate(schema, {"log": {"entries": entries[:count]}},
                              {"site": [{"@name": BASE, "alerts": []}]}, BASE, "test", scan_ok=True, auth_ok=True)
            result["commit"] = "a" * 40
            self.assertEqual(result["coverage"]["percent"], count)
            self.assertEqual(bool(check(result, commit="a" * 40,
                                        inventory={f"GET {path}" for path in schema["paths"]}, evidence=[])), count == 79)

    def test_runner_preserves_zap_errors_timeout_missing_report_and_authentication_failure(self):
        schema = {"paths": {"/api/me/": {"get": {"responses": {"200": {}}}}}}
        cases = ((0, True, True, False, 0), (0, True, True, True, 0),
                 (1, True, True, False, 1), (2, True, True, False, 1),
                 ("timeout", True, True, False, 1), (0, False, True, False, 1),
                 (0, True, False, False, 1))
        for docker_code, auth, report_exists, high, expected in cases:
            with self.subTest(case=(docker_code, auth, report_exists, high)), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "security/zap").mkdir(parents=True)
                (root / "security/zap/severity-evidence.json").write_text("[]", encoding="utf-8")

                def prepare(private, base):
                    har = {"log": {"entries": [{"request": {"method": "GET", "url": BASE + "/api/me/",
                                              "headers": [{"name": "Authorization", "value": "Bearer test"}]},
                                              "response": {"status": 200}}]}}
                    alerts = [{"pluginid": "40018", "riskcode": 3, "instances": [{"method": "GET", "uri": BASE + "/api/me/"}]}] if high else []
                    (private / "coverage.har").write_text(json.dumps(har), encoding="utf-8")
                    if report_exists:
                        (private / "zap.json").write_text(json.dumps({"site": [{"@name": BASE, "alerts": alerts}]}), encoding="utf-8")
                    (private / "zap.html").write_text("<html>report</html>", encoding="utf-8")
                    return schema, "test"

                def docker(command, **kwargs):
                    if command[1] == "rm":
                        return SimpleNamespace(returncode=0)
                    if docker_code == "timeout":
                        raise subprocess.TimeoutExpired(command, 720)
                    return SimpleNamespace(returncode=docker_code)

                identity = (200, {"username": "analista", "roles": ["Analista"]}) if auth else (401, {})
                with patch.dict(os.environ, {"STAGING_URL": BASE, "STAGING_COMMIT": "a" * 40, "STAGING_DAST_USERNAME": "analista"}), \
                        patch("security.zap_runner.ROOT", root), \
                        patch("security.zap_runner.prepare", side_effect=prepare), \
                        patch("security.zap_runner.subprocess.run", side_effect=docker), \
                        patch("security.zap_runner.request_json", return_value=identity), \
                        patch("security.zap_runner.os.getuid", return_value=1000, create=True), \
                        patch("security.zap_runner.os.getgid", return_value=1000, create=True), patch("builtins.print"):
                    self.assertEqual(run_scan(), expected)
                result = json.loads((root / "reports/dast.json").read_text(encoding="utf-8"))
                self.assertEqual(result["complete"], expected == 0)
                self.assertEqual(result["passed"], expected == 0 and not high)
                self.assertTrue((root / "reports/dast.html").is_file())
                self.assertTrue((root / "reports/coverage.json").is_file())

    def test_workflow_issues_precede_gate_and_reports_survive_failures(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/test_build.yaml").read_text(encoding="utf-8"))
        job = workflow["jobs"]["staging"]
        self.assertEqual(job["needs"], "quality")
        self.assertEqual(job["environment"], "staging")
        self.assertEqual(job["permissions"], {"contents": "read", "issues": "write"})
        self.assertIn("github.event_name != 'pull_request'", job["if"])
        steps = job["steps"]
        scan = next(i for i, step in enumerate(steps) if step.get("id") == "zap")
        issues = next(i for i, step in enumerate(steps) if "security/zap/issues.py" in step.get("run", ""))
        gate = next(i for i, step in enumerate(steps) if "security/zap/gate.py" in step.get("run", ""))
        self.assertLess(scan, issues)
        self.assertLess(issues, gate)
        for index in (issues, gate):
            self.assertIn("always()", steps[index]["if"])
            self.assertIn("steps.zap.outcome == 'failure'", steps[index]["if"])
        self.assertEqual(steps[issues]["env"]["GITHUB_TOKEN"], "${{ github.token }}")
        for step in steps:
            self.assertNotIn("|| true", step.get("run", ""))
            self.assertFalse(step.get("continue-on-error", False))
            if step.get("uses", "").startswith("actions/upload-artifact@"):
                self.assertEqual(step["if"], "always()")

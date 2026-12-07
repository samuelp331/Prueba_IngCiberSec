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
from security.zap_runner import run_scan, build_plan

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:8000"


class DastWorkflowTests(unittest.TestCase):
    def test_reports_are_scoped_to_the_staging_origin(self):
        plan = build_plan(BASE, {}, {'fixtures': {'incidentes': [1], 'acciones': [1]}}, 'synthetic')
        reports = [job for job in plan['jobs'] if job['type'] == 'report']
        self.assertTrue(reports)
        self.assertTrue(all(job['sites'] == [BASE] for job in reports))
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
                    self.assertIn('-silent', command)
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

    def test_untrusted_branches_run_dast_without_write_permissions(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/test_build.yaml").read_text(encoding="utf-8"))
        events = workflow.get('on', workflow.get(True))
        self.assertIn('push', events)
        self.assertIsNone(events['push'])
        self.assertEqual(set(events['pull_request']['branches']), {'main', 'develop'})
        self.assertEqual(workflow['permissions'], {'contents': 'read'})
        job = workflow["jobs"]["container"]
        self.assertNotIn('if', job)
        self.assertNotIn('environment', job)
        self.assertEqual(job["permissions"], {"contents": "read"})
        steps = job["steps"]
        scan = next(i for i, step in enumerate(steps) if step.get("id") == "zap")
        gate = next(i for i, step in enumerate(steps) if "security/zap/gate.py" in step.get("run", ""))
        self.assertLess(scan, gate)
        self.assertFalse(any('security/zap/issues.py' in step.get('run', '') for step in steps))
        for index in (gate,):
            self.assertIn("always()", steps[index]["if"])
            self.assertIn("steps.zap.outcome == 'failure'", steps[index]["if"])
        for step in steps:
            self.assertNotIn("|| true", step.get("run", ""))
            self.assertFalse(step.get("continue-on-error", False))
            if step.get("uses", "").startswith("actions/upload-artifact@"):
                self.assertEqual(step["if"], "success()" if "SBOM" in step["name"] else "always()")
        self.assertEqual(set(workflow['jobs']['summary']['needs']), {'tests', 'sast', 'sca', 'container', 'secrets', 'iac'})

    def test_dast_secret_reaches_only_the_credential_preparation_step(self):
        workflow = (ROOT / ".github/workflows/test_build.yaml").read_text(encoding="utf-8")
        self.assertEqual(workflow.count("${{ secrets."), 1)
        steps = yaml.safe_load(workflow)["jobs"]["container"]["steps"]
        prepare = next(s for s in steps if "staging_runner.py prepare" in s.get("run", ""))
        self.assertEqual(prepare["env"], {"STAGING_DAST_PASSWORD_SECRET": "${{ secrets.STAGING_DAST_PASSWORD }}"})

    def test_sbom_artifacts_are_published_only_after_successful_gates(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/test_build.yaml").read_text(encoding="utf-8"))
        uploads = [(job, step) for job, data in workflow["jobs"].items() for step in data.get("steps", [])
                   if step.get("uses", "").startswith("actions/upload-artifact@")]
        sboms = [(job, step) for job, step in uploads if "sbom" in step["with"]["path"]]
        self.assertEqual({job for job, _ in sboms}, {"sca", "container"})
        for job, step in sboms:
            self.assertEqual(step["if"], "success()")
            self.assertTrue(step["with"]["name"].startswith("sbom"))
        for job, step in uploads:
            if (job, step) not in sboms:
                self.assertNotIn("sbom", step["with"]["path"])

    def test_privileged_review_only_checks_out_protected_default_branch(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/security_review.yaml').read_text())
        steps = workflow['jobs']['review']['steps']
        checkout = next(s for s in steps if s.get('uses', '').startswith('actions/checkout@'))
        self.assertEqual(checkout['with']['ref'], '${{ github.event.repository.default_branch }}')
        self.assertFalse(any('download-artifact' in s.get('uses', '') for s in steps))

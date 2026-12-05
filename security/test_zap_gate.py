import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from security.zap.gate import check, main
from security.zap.severity import base_score, classify
from security.zap_policy import evaluate


class DastGateTests(unittest.TestCase):
    def setUp(self):
        self.commit = "a" * 40
        self.schema = {"paths": {f"/api/items/{n}/": {"get": {"responses": {"200": {}}}} for n in range(10)}}
        self.inventory = {f"GET {path}" for path in self.schema["paths"]}
        self.har = {"log": {"entries": [
            {"request": {"method": "GET", "url": "http://localhost" + path,
                         "headers": [{"name": "Authorization", "value": "Bearer test"}]},
             "response": {"status": 200}} for path in list(self.schema["paths"])[:8]
        ]}}
        self.report = {"site": [{"@name": "http://localhost", "alerts": []}]}

    def result(self, risk=None, evidence=None):
        if risk is not None:
            self.report["site"][0]["alerts"] = [{"riskcode": risk, "pluginid": "40018", "instances": [
                {"method": "GET", "uri": "http://localhost/api/items/0/"}]}]
        result = evaluate(self.schema, self.har, self.report, "http://localhost", "test",
                          scan_ok=True, auth_ok=True, evidence=evidence)
        result["commit"] = self.commit
        return result

    def review(self):
        identity = {"rule": "40018", "method": "GET", "path": "/api/items/0/", "parameter": ""}
        return {"fingerprint": hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest(),
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "reference": "https://example.invalid/review/1", "reviewer": "test-reviewer",
                "reviewed_at": "2026-01-01",
                "rationale": "Synthetic fixture: network, low complexity, no privileges or interaction; same scope, high C/I/A."}

    def gate(self, result, evidence=None):
        return check(result, commit=self.commit, inventory=self.inventory, evidence=evidence or [])

    def test_medium_passes_and_high_blocks_even_if_passed_flag_is_forged(self):
        self.assertEqual(self.gate(self.result(2)), [])
        result = self.result(3)
        result.update(passed=True, errors=[])
        self.assertIn("Hallazgos HIGH: 1.", self.gate(result))

    def test_critical_requires_reviewed_matching_evidence(self):
        evidence = [self.review()]
        result = self.result(3, evidence)
        self.assertEqual(result["findings"][0]["native_risk"], "HIGH")
        self.assertEqual(result["findings"][0]["risk"], "CRITICAL")
        self.assertEqual(result["findings"][0]["severity_evidence"]["score"], 9.8)
        self.assertIn("Hallazgos CRITICAL: 1.", self.gate(result, evidence))
        with self.assertRaises(ValueError):
            self.gate(result)  # La revision debe existir en la politica versionada.
        evidence[0]["fingerprint"] = "0" * 64
        self.assertEqual(self.result(3, evidence)["findings"][0]["risk"], "HIGH")

    def test_review_can_escalate_medium_but_never_downgrade_high(self):
        evidence = [self.review()]
        self.assertEqual(self.result(2, evidence)["findings"][0]["risk"], "CRITICAL")
        evidence[0]["vector"] = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
        self.assertEqual(self.result(3, evidence)["findings"][0]["risk"], "HIGH")

    def test_invalid_reviews_fail_closed(self):
        for field, value in (("reference", "http://example.invalid"), ("reviewer", ""),
                             ("rationale", ""), ("reviewed_at", "2999-01-01"),
                             ("vector", "CVSS:3.1/AV:N")):
            review = self.review()
            review[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                classify([], [review])
        with self.assertRaises(ValueError):
            classify([], [self.review(), self.review()])

    def test_invalid_or_missing_reports_never_pass(self):
        for report in ({}, {"site": []}, {"site": [{"@name": "http://localhost"}]}, {"site": None}):
            self.report = report
            self.assertFalse(self.result()["passed"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            for text in (None, "{bad json", "null", "{}"):
                if text is not None:
                    path.write_text(text, encoding="utf-8")
                with self.subTest(text=text):
                    self.assertEqual(main([str(path)]), 1)

    def test_authentication_scan_and_commit_failures_block(self):
        baseline = self.result()
        self.assertEqual(self.gate(baseline), [])
        for field in ("auth_ok", "scan_ok", "complete"):
            result = copy.deepcopy(baseline)
            result[field] = False
            self.assertTrue(self.gate(result))
            del result[field]
            with self.assertRaises(ValueError):
                self.gate(result)
        baseline["commit"] = "b" * 40
        with self.assertRaises(ValueError):
            self.gate(baseline)

    def test_coverage_below_eighty_and_inconsistent_evidence_block(self):
        self.har["log"]["entries"].pop()
        self.assertIn("Cobertura OpenAPI inferior al 80%.", self.gate(self.result()))
        for field, value in (("covered", 8), ("total", 0), ("percent", 80),
                             ("evidence_valid", False), ("operations", ["GET /invented/"])):
            result = self.result()
            result["coverage"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.gate(result)

    def test_cli_accepts_valid_report_and_rejects_high(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"STAGING_COMMIT": self.commit}):
            root = Path(directory)
            (root / "security/zap").mkdir(parents=True)
            (root / "security/openapi.yaml").write_text(json.dumps(self.schema), encoding="utf-8")
            (root / "security/zap/severity-evidence.json").write_text("[]", encoding="utf-8")
            report = root / "dast.json"
            with patch("security.zap.gate.ROOT", root):
                for risk, code in ((2, 0), (3, 1)):
                    report.write_text(json.dumps(self.result(risk)), encoding="utf-8")
                    self.assertEqual(main([str(report)]), code)

    def test_cvss_base_vectors_scope_privileges_and_zero_impact(self):
        vectors = {
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
            "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
            "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
            "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N": 5.4,
            "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": 7.2,
            "AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N": 0.0,
        }
        for vector, expected in vectors.items():
            with self.subTest(vector=vector):
                self.assertEqual(base_score("CVSS:3.1/" + vector), expected)
        for vector in ("CVSS:3.0/AV:N", self.review()["vector"] + "/AV:N", self.review()["vector"].replace("AV:N", "AV:Z")):
            with self.assertRaises(ValueError):
                base_score(vector)

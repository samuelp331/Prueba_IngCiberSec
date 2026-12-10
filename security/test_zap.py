import copy
import json
import os
import re
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import yaml
import jwt

from security.zap_policy import coverage, evaluate, findings
from security.zap_issues import publish
from security.zap_runner import build_plan, ensure_token_budget, write_safe_html

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:8000"


class ZapPolicyTests(unittest.TestCase):
    def setUp(self):
        self.schema = yaml.safe_load((ROOT / "security/openapi.yaml").read_text(encoding="utf-8"))
        fixture = {"fixtures": {"incidentes": [1], "acciones": [1]}}
        self.plan = build_plan(BASE, self.schema, fixture, "test-token")
        self.har = {"log": {"entries": [{
            "request": {"url": item["url"], "method": item["method"],
                        "headers": [{"name": "Authorization", "value": "Bearer test-token"}]},
            "response": {"status": item["responseCode"]},
        } for item in self.plan["jobs"][1]["requests"]]}}
        self.report = {"site": [{"@name": BASE, "alerts": []}]}

    def test_all_operations_remain_in_denominator(self):
        result = coverage(self.schema, self.har, BASE, "test-token")
        self.assertEqual((result["covered"], result["total"]), (9, 11))
        self.assertTrue(result["passed"])
        self.assertIn("POST /api/token/", result["missing"])

    def test_token_endpoints_complete_openapi_coverage(self):
        credentials = {"username": "dast-analista", "password": "synthetic-not-a-credential", "refresh": "synthetic-refresh"}
        plan = build_plan(BASE, self.schema, {"fixtures": {"incidentes": [1], "acciones": [1]}}, "test-token", credentials)
        har = {"log": {"entries": [{
            "request": {"url": item["url"], "method": item["method"],
                        "headers": [{"name": "Authorization", "value": "Bearer test-token"}]},
            "response": {"status": item["responseCode"]},
        } for item in plan["jobs"][1]["requests"]]}}
        result = coverage(self.schema, har, BASE, "test-token")
        self.assertEqual((result["covered"], result["total"], result["missing"]), (11, 11, []))
        bodies = {item["url"]: json.loads(item["data"]) for item in plan["jobs"][1]["requests"] if item["method"] == "POST" and "/token" in item["url"]}
        self.assertEqual(bodies[BASE + "/api/token/refresh/"], {"refresh": "synthetic-refresh"})

    def test_duplicates_errors_wrong_host_or_token_do_not_inflate_coverage(self):
        entry = self.har["log"]["entries"][0]
        har = {"log": {"entries": [entry, copy.deepcopy(entry)]}}
        for change in ("status", "token", "host"):
            invalid = copy.deepcopy(self.har["log"]["entries"][1])
            if change == "status":
                invalid["response"]["status"] = 401
            elif change == "token":
                invalid["request"]["headers"] = []
            else:
                invalid["request"]["url"] = "https://other.invalid/api/incidentes/"
            har["log"]["entries"].append(invalid)
        self.assertEqual(coverage(self.schema, har, BASE, "test-token")["covered"], 1)

    def test_below_threshold_blocks(self):
        self.har["log"]["entries"].pop()
        result = evaluate(self.schema, self.har, self.report, BASE, "test-token", scan_ok=True, auth_ok=True)
        self.assertFalse(result["passed"])

    def test_exactly_eighty_percent_passes(self):
        schema = {"paths": {f"/api/item{n}/": {"get": {"responses": {"200": {}}}} for n in range(5)}}
        entries = []
        for n in range(4):
            entry = copy.deepcopy(self.har["log"]["entries"][0])
            entry["request"]["url"] = BASE + f"/api/item{n}/"
            entries.append(entry)
        result = coverage(schema, {"log": {"entries": entries}}, BASE, "test-token")
        self.assertEqual(result["percent"], 80)
        self.assertTrue(result["passed"])

    def alert(self, risk):
        return {"riskcode": str(risk), "pluginid": "10038", "evidence": "secret",
                "instances": [{"uri": BASE + "/api/incidentes/1/?token=secret", "method": "GET"}]}

    def test_high_blocks_medium_does_not(self):
        for risk, passed in ((2, True), (3, False)):
            with self.subTest(risk=risk):
                self.report["site"][0]["alerts"] = [self.alert(risk)]
                result = evaluate(self.schema, self.har, self.report, BASE, "test-token", scan_ok=True, auth_ok=True)
                self.assertEqual(result["passed"], passed)
                self.assertNotIn("secret", json.dumps(result))
                self.assertEqual(result["findings"][0]["path"], "/api/incidentes/{id}/")

    def test_missing_report_unknown_risk_and_incomplete_scan_fail_closed(self):
        for scan, auth, report in ((False, True, self.report), (True, False, self.report), (True, True, {})):
            self.assertFalse(evaluate(self.schema, self.har, report, BASE, "test-token", scan_ok=scan, auth_ok=auth)["passed"])
        for risk in (4, 99):
            self.report["site"][0]["alerts"] = [self.alert(risk)]
            with self.assertRaises(ValueError):
                findings(self.report, self.schema, BASE)

    def test_existing_medium_issue_is_updated_and_reopened(self):
        self.report["site"][0]["alerts"] = [self.alert(2)]
        summary = evaluate(self.schema, self.har, self.report, BASE, "test-token", scan_ok=True, auth_ok=True)
        summary["commit"] = "a" * 40
        calls = []
        existing = []
        def api(method, path, data=None):
            calls.append((method, path, data))
            if path.startswith("issues?"):
                return existing.copy()
            if method == "POST" and path == "issues":
                value = {"number": 7, **data}
                existing.append(value)
                return value
            return {}
        with patch.dict(os.environ, {"GITHUB_SHA": "a" * 40, "GITHUB_REPOSITORY": "test/repo", "GITHUB_RUN_ID": "1"}):
            publish(summary, api)
            publish(summary, api)
        self.assertEqual(sum(method == "POST" and path == "issues" for method, path, _ in calls), 1)
        self.assertTrue(any(method == "PATCH" and data["state"] == "open" for method, _, data in calls))

    def test_plan_requires_warnings_to_fail_and_exports_real_traffic(self):
        self.assertTrue(self.plan["env"]["parameters"]["failOnWarning"])
        self.assertEqual([job["type"] for job in self.plan["jobs"]],
                         ["openapi", "requestor", "export", "activeScan", "passiveScan-wait", "report", "report"])
        self.assertEqual([job["parameters"]["template"] for job in self.plan["jobs"] if job["type"] == "report"],
                         ["traditional-json", "traditional-html"])
        self.assertEqual(self.plan["jobs"][0]["parameters"]["targetUrl"], BASE)

    def test_only_registered_rules_are_disabled(self):
        # Cada regla desactivada necesita su fila en docs/SUPPRESSIONS.md (S-DAST-xx).
        scan = next(job for job in self.plan["jobs"] if job["type"] == "activeScan")
        policy = scan["policyDefinition"]
        self.assertEqual((policy["defaultStrength"], policy["defaultThreshold"]), ("Low", "Medium"))
        disabled = {rule["id"]: rule["threshold"] for rule in policy.get("rules", [])}
        self.assertEqual(disabled, {40045: "Off"})
        register = (Path(__file__).resolve().parents[1] / "docs/SUPPRESSIONS.md").read_text(encoding="utf-8")
        self.assertIn("| S-DAST-01 | ZAP 40045", register)

    def test_context_only_matches_staging_api(self):
        pattern = self.plan["env"]["contexts"][0]["includePaths"][0]
        self.assertTrue(re.fullmatch(pattern, BASE + "/api/me/"))
        for url in (BASE + "/admin/", "https://other.invalid/api/me/", "http://127.0.0.1:8001/api/me/", BASE + ".other.invalid/api/me/"):
            self.assertIsNone(re.fullmatch(pattern, url))
        with self.assertRaises(ValueError):
            build_plan("https://external.invalid", self.schema, {}, "example")

    def test_token_must_outlive_scan_with_margin(self):
        for expiration, valid in ((1900, True), (1780, True), (1779, False), (999, False), (None, False)):
            claims = {"exp": expiration} if expiration is not None else {}
            token = jwt.encode(claims, "test-signing-key-with-at-least-32-characters", algorithm="HS256")
            with self.subTest(expiration=expiration), patch("security.zap_runner.time.time", return_value=1000):
                if valid:
                    ensure_token_budget(token)
                else:
                    with self.assertRaises(ValueError):
                        ensure_token_budget(token)

    def test_html_escapes_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dast.html"
            write_safe_html(path, {"errors": ["<script>alert(1)</script>"]})
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("<script>", content)
            self.assertIn("&lt;script&gt;", content)

import copy
import io
import json
import os
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from security.zap.issues import LABEL, publish, github
from security.zap_policy import findings

BASE = "http://localhost"


class MediumIssuesTests(unittest.TestCase):
    def setUp(self):
        self.schema = {"paths": {"/api/items/{id}/": {"get": {"responses": {"200": {}},
                        "parameters": [{"name": "search"}, {"name": "sort"}]}}}}
        self.env = patch.dict(os.environ, {"GITHUB_SHA": "a" * 40, "GITHUB_REPOSITORY": "test/repo",
                                         "GITHUB_RUN_ID": "123", "GITHUB_TOKEN": "fake-token"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.calls, self.existing = [], []
        self.label_exists = False

    def api(self, method, path, data=None):
        self.calls.append((method, path, data))
        if method == "GET" and path.startswith("labels/") and not self.label_exists:
            raise HTTPError("https://api.github.com", 404, "missing", {}, io.BytesIO())
        if method == "POST" and path == "labels":
            self.label_exists = True
        if method == "GET" and path.startswith("issues?"):
            return self.existing.copy()
        if method == "POST" and path == "issues":
            created = {"number": len(self.existing) + 1, **data}
            self.existing.append(created)
            return created
        return {}

    def summary(self, parameters=("search",), *, risk=2, record_id=12, secret="private-payload"):
        report = {"site": [{"@name": BASE, "alerts": [{"pluginid": "10038", "riskcode": risk,
            "desc": secret, "solution": secret, "instances": [
                {"uri": BASE + f"/api/items/{record_id}/?password={secret}", "method": "GET",
                 "param": param, "evidence": secret, "attack": secret} for param in parameters]}]}]}
        return {"schema_version": 1, "commit": "a" * 40, "passed": False,
                "findings": findings(report, self.schema, BASE)}

    def publish(self, summary):
        publish(summary, self.api, schema=self.schema)

    def test_create_label_issue_then_update_without_duplicate_even_after_label_removed(self):
        self.publish(self.summary())
        self.assertEqual(len(self.existing), 1)
        self.assertEqual(self.existing[0]["labels"], [LABEL])
        self.existing[0].update(labels=[], state="closed")
        with patch.dict(os.environ, {"GITHUB_RUN_ID": "456"}):
            self.publish(self.summary(record_id=99))
        self.assertEqual(len(self.existing), 1)
        updates = [data for method, path, data in self.calls if method == "PATCH"]
        self.assertEqual(updates[0]["state"], "open")
        self.assertIn("/actions/runs/456", updates[0]["body"])
        self.assertIn(("POST", "issues/1/labels", {"labels": [LABEL]}), self.calls)
        self.assertEqual(sum(method == "POST" and path == "labels" for method, path, _ in self.calls), 1)

    def test_distinct_parameters_create_distinct_issues_and_duplicate_instances_collapse(self):
        self.publish(self.summary(("search", "sort", "search")))
        self.assertEqual(len(self.existing), 2)
        self.assertNotEqual(self.existing[0]["body"], self.existing[1]["body"])

    def test_sensitive_fields_are_never_published_and_guidance_is_present(self):
        secret = '.'.join(('eyJhbGciOiJIUzI1NiJ9', 'private', 'signature'))
        summary = self.summary(("search", secret), secret=secret)
        for item in summary["findings"]:
            item.update(description=secret, solution="password=hidden-password", reference="https://evil.invalid/" + secret)
        self.publish(summary)
        output = json.dumps(self.calls)
        for forbidden in (secret, "hidden-password", "evil.invalid", "?password="):
            self.assertNotIn(forbidden, output)
        for issue in self.existing:
            self.assertIn("Descripcion:", issue["body"])
            self.assertIn("Solucion:", issue["body"])
            self.assertIn("https://github.com/test/repo/actions/runs/123", issue["body"])
            self.assertIn("https://www.zaproxy.org/docs/alerts/10038/", issue["body"])

    def test_only_medium_is_published_even_when_high_blocks_summary(self):
        summary = self.summary()
        summary["findings"] += self.summary(("sort",), risk=3)["findings"]
        self.publish(summary)
        self.assertEqual(len(self.existing), 1)
        self.assertIn("`search`", self.existing[0]["body"])

    def test_no_medium_makes_no_api_calls_and_invalid_fingerprint_fails_before_writes(self):
        self.publish(self.summary(risk=3))
        self.assertEqual(self.calls, [])
        summary = self.summary()
        summary["findings"][0]["parameter"] = "sort"
        with self.assertRaises(ValueError):
            self.publish(summary)
        self.assertEqual(self.calls, [])

    def test_pagination_finds_existing_issue_and_ignores_pull_requests(self):
        self.publish(self.summary())
        match = copy.deepcopy(self.existing[0])
        self.calls.clear()
        def paginated(method, path, data=None):
            if path.startswith("issues?"):
                if path.endswith("page=1"):
                    return [{**match, "pull_request": {}}] + [{"number": n, "body": "unrelated"} for n in range(99)]
                return [match]
            return self.api(method, path, data)
        publish(self.summary(), paginated, schema=self.schema)
        self.assertTrue(any(method == "PATCH" for method, _, _ in self.calls))
        self.assertFalse(any(method == "POST" and path == "issues" for method, path, _ in self.calls))

    def test_label_creation_race_and_permission_failure(self):
        self.label_exists = False
        def raced(method, path, data=None):
            if method == "POST" and path == "labels":
                self.label_exists = True
                raise HTTPError("https://api.github.com", 422, "already exists", {}, io.BytesIO())
            return self.api(method, path, data)
        publish(self.summary(), raced, schema=self.schema)
        self.assertEqual(len(self.existing), 1)
        with patch("security.zap.issues.urlopen", side_effect=HTTPError("https://api.github.com", 403, "denied", {}, io.BytesIO())):
            with self.assertRaises(HTTPError):
                github("POST", "issues", {})

    def test_ambiguous_create_failure_is_not_retried(self):
        with patch("security.zap.issues.urlopen", side_effect=HTTPError("https://api.github.com", 500, "failed", {}, io.BytesIO())) as call:
            with self.assertRaises(HTTPError):
                github("POST", "issues", {})
            self.assertEqual(call.call_count, 1)

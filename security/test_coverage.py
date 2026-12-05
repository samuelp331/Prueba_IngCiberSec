import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from security.zap.coverage import coverage, main

BASE = "http://127.0.0.1:8000"


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.schema = {"paths": {f"/api/items{n}/{{id}}/": {
            "get": {"responses": {"200": {}}},
            "post": {"responses": {"201": {}}},
        } for n in range(5)}}
        self.entries = [self.entry(f"/api/items{n}/12/", method, status)
                        for n in range(5) for method, status in (("GET", 200), ("POST", 201))]

    def entry(self, path, method="GET", status=200):
        return {"request": {"url": BASE + path, "method": method,
                            "headers": [{"name": "Authorization", "value": "Bearer example"}]},
                "response": {"status": status}}

    def test_eight_of_ten_passes_and_seven_fails(self):
        for count, expected in ((8, True), (7, False)):
            result = coverage(self.schema, {"log": {"entries": self.entries[:count]}}, BASE, "example")
            self.assertEqual((result["covered"], result["total"]), (count, 10))
            self.assertEqual(result["passed"], expected)
            self.assertEqual(len(result["missing"]), 10 - count)

    def test_error_and_undocumented_success_responses_do_not_count(self):
        for status in (401, 403, 404, 500, 201):
            result = coverage(self.schema, {"log": {"entries": [self.entry('/api/items0/12/', status=status)]}}, BASE, "example")
            self.assertEqual(result["covered"], 0)

    def test_literal_route_has_priority_and_query_does_not_add_operations(self):
        schema = {"paths": {
            "/api/items/{id}/": {"get": {"responses": {"200": {}}}},
            "/api/items/search/": {"get": {"responses": {"200": {}}}},
        }}
        har = {"log": {"entries": [self.entry('/api/items/search/?q=one'), self.entry('/api/items/search/?q=two')]}}
        result = coverage(schema, har, BASE, "example")
        self.assertEqual(result["operations"], ["GET /api/items/search/"])
        self.assertEqual(result["missing"], ["GET /api/items/{id}/"])

    def test_empty_inventory_and_missing_evidence_are_rejected(self):
        for schema, har in (({"paths": {}}, {"log": {"entries": self.entries}}),
                            (self.schema, {}), (self.schema, {"log": {"entries": []}})):
            with self.assertRaises(ValueError):
                coverage(schema, har, BASE, "example")

    def test_cli_always_writes_report_and_returns_gate_status(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {"ZAP_ACCESS_TOKEN": "example"}):
            root = Path(directory)
            spec, har, output = (root / name for name in ("spec.json", "traffic.har", "coverage.json"))
            spec.write_text(json.dumps(self.schema))
            args = ["--spec", str(spec), "--har", str(har), "--base-url", BASE, "--output", str(output)]
            for entries, exit_code in ((self.entries[:8], 0), (self.entries[:7], 1), ([], 1)):
                har.write_text(json.dumps({"log": {"entries": entries}}))
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(args), exit_code)
                report = json.loads(output.read_text())
                self.assertEqual(report["passed"], exit_code == 0)
                self.assertNotIn("example", output.read_text())
            har.unlink()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 1)
            self.assertFalse(json.loads(output.read_text())["evidence_valid"])

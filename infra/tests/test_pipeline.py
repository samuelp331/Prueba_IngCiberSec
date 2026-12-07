from datetime import date
import json
from pathlib import Path
import re
import unittest

from infra.evaluate import sanitize_checkov

ROOT = Path(__file__).resolve().parents[2]


class PipelineTests(unittest.TestCase):
    def test_sanitizer_drops_code_values_paths_and_plan(self):
        report = {"summary": {"passed": 1, "failed": 1}, "results": {
            "failed_checks": [{"check_id": "CKV_TEST", "resource": "aws_resource.test", "code_block": "secret", "file_abs_path": "private", "evaluated_keys": ["password"]}],
            "skipped_checks": [], "parsing_errors": [], "plan": "secret",
        }}
        result = json.dumps(sanitize_checkov(report))
        self.assertNotIn("secret", result)
        self.assertNotIn("private", result)
        self.assertNotIn("password", result)

    def test_exception_register_matches_inline_suppressions(self):
        registered = json.loads((ROOT / "infra/checks/exceptions.json").read_text())
        expected = set()
        for entry in registered:
            self.assertTrue(entry["reason"] and entry["owner"] and entry["compensation"])
            self.assertGreaterEqual(date.fromisoformat(entry["review_by"]), date.today(), "Review expired Checkov exception")
            expected.add((entry["file"], entry["check"], entry["reason"]))
        actual = set()
        for path in (ROOT / "modules/security-baseline").rglob("*.tf"):
            for check, comment in re.findall(r'#checkov:skip=(\w+):([^\r\n]+)', path.read_text()):
                suffix = ' See infra/checks/exceptions.json.'
                self.assertTrue(comment.endswith(suffix), 'Unregistered Checkov suppression')
                actual.add((path.relative_to(ROOT).as_posix(), check, comment.removesuffix(suffix)))
        self.assertEqual(expected, actual)

    def test_workflow_no_apply_and_no_failure_masking(self):
        workflow = (ROOT / ".github/workflows/iac.yaml").read_text()
        self.assertNotIn("terraform apply", workflow)
        self.assertNotIn("continue-on-error", workflow)
        self.assertNotIn("soft-fail", workflow)
        self.assertNotIn("|| true", workflow)
        self.assertIn("if: always()", workflow)
        self.assertIn("contents: read", workflow)
        self.assertNotIn("id-token:", workflow)
        for action in re.findall(r'uses: ([^\s]+)', workflow):
            self.assertRegex(action, r'^[\w/-]+@[0-9a-f]{40}$')
        upload = workflow.split("path: |", 1)[1].split("retention-days:")[0]
        self.assertNotIn(".work", upload)
        self.assertNotIn("tfstate", upload)
        self.assertNotIn(".tfplan", upload)


if __name__ == "__main__":
    unittest.main()

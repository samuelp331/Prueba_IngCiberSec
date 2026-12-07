import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from security import secrets_scan


class IncrementalSecretScanTests(unittest.TestCase):
    def run_main(self, *argv):
        commands = []

        def fake_run(command, **kwargs):
            commands.append(command)
            out = next(part.split(':/out')[0] for part in command if part.endswith(':/out'))
            Path(out, 'raw.json').write_text('[]', encoding='utf-8')
            return SimpleNamespace(returncode=0)

        with tempfile.TemporaryDirectory() as directory, patch.object(secrets_scan.subprocess, 'run', side_effect=fake_run):
            output = Path(directory) / 'secrets.json'
            code = secrets_scan.main([*argv, '--output', str(output)])
            report = json.loads(output.read_text()) if output.exists() else None
        return code, commands, report

    def test_push_scans_full_history(self):
        code, commands, report = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn('--log-opts=HEAD', commands[0])
        self.assertEqual(report['scope'], 'history reachable from HEAD')

    def test_pull_request_scans_only_its_commit_range(self):
        commit_range = 'a' * 40 + '..' + 'b' * 40
        code, commands, report = self.run_main('--range', commit_range)
        self.assertEqual(code, 0)
        self.assertIn('--log-opts=' + commit_range, commands[0])
        self.assertEqual(report['scope'], 'commits ' + commit_range)

    def test_posix_runs_gitleaks_as_directory_owner_without_capabilities(self):
        # Linux runners create 0700 temp dirs; root without CAP_DAC_OVERRIDE cannot use them.
        with patch.object(secrets_scan.os, 'getuid', create=True, return_value=1001), \
                patch.object(secrets_scan.os, 'getgid', create=True, return_value=127):
            code, commands, _ = self.run_main()
        self.assertEqual(code, 0)
        command = commands[0]
        self.assertEqual(command[command.index('--user') + 1], '1001:127')
        self.assertEqual(command[command.index('--cap-drop') + 1], 'ALL')
        self.assertNotIn('--cap-add', command)
        self.assertNotIn('--privileged', command)

    def test_invalid_or_misplaced_ranges_are_rejected_before_scanning(self):
        for argv in (['--range', 'HEAD~5..HEAD'], ['--range', 'a' * 40 + '..' + 'b' * 40 + ' --all'],
                     ['--range', 'a' * 40 + '..' + 'b' * 40, '--directory', '.']):
            with self.subTest(argv=argv):
                code, commands, _ = self.run_main(*argv)
                self.assertEqual(code, 2)
                self.assertEqual(commands, [])


if __name__ == '__main__':
    unittest.main()

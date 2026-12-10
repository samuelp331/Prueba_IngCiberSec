import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security import gate


class GateTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        for folder in ('config', 'fleetsec', 'security'):
            (self.root / folder).mkdir()
        (self.root / 'fleetsec/api.py').write_text('unsafe()\n', encoding='utf-8')
        (self.root / 'config/settings.py').write_text('DEBUG = False\n', encoding='utf-8')
        (self.root / 'security/sast-exceptions.json').write_text('[]')
        (self.root / 'requirements.in').write_text('django\n')
        (self.root / 'requirements-dev.in').write_text('-r requirements.in\n')
        (self.root / 'vapt').mkdir()
        (self.root / 'vapt/requirements.in').write_text('django\n')
        for name in ('requirements.txt', 'requirements-dev.txt', 'vapt/requirements.txt'):
            (self.root / name).write_text('django==5.2.20\nsqlparse==0.6.1\n')
        self.patch = patch.object(gate, 'ROOT', self.root)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def run_gate(self, kind, report):
        path = self.root / 'report.json'
        path.write_text(json.dumps(report), encoding='utf-8')
        with patch('builtins.print'):
            return gate.main([kind, str(path)])

    def sast(self):
        return {'results': [], 'errors': [], 'skipped_rules': [],
                'paths': {'scanned': ['config/settings.py', 'fleetsec/api.py']}}

    def sca(self, name='django', score=7.9):
        return {'SchemaVersion': 2, 'Results': [
            {'Target': target + '/requirements.txt', 'Type': 'pip', 'Class': 'lang-pkgs',
             'Packages': [{'Name': 'django', 'Version': '5.2.20'}, {'Name': 'sqlparse', 'Version': '0.6.1'}],
             'Vulnerabilities': [{'PkgName': name, 'InstalledVersion': '5.2.20' if name == 'django' else '0.6.1',
                                  'VulnerabilityID': 'SYNTHETIC', 'CVSS': {'test': {'V3Score': score}}}]}
            for target in ('runtime', 'development', 'vapt')]}

    def test_sast_requires_full_inventory_and_explicit_report(self):
        self.assertEqual(self.run_gate('sast', self.sast()), 0)
        for field in ('results', 'errors', 'paths', 'skipped_rules'):
            data = self.sast()
            del data[field]
            self.assertEqual(self.run_gate('sast', data), 2)
        for files in ([], ['config/settings.py'], ['not-real.py']):
            data = self.sast()
            data['paths']['scanned'] = files
            self.assertEqual(self.run_gate('sast', data), 2)

    def test_sast_blocks_high_and_invalid_positions(self):
        data = self.sast()
        finding = {'check_id': 'test-rule', 'extra': {'severity': 'HIGH'}, 'path': 'fleetsec/api.py',
                   'start': {'line': 1}, 'end': {'line': 1}}
        data['results'] = [finding]
        self.assertEqual(self.run_gate('sast', data), 1)
        finding['start']['line'] = -1
        self.assertEqual(self.run_gate('sast', data), 2)

    def test_sca_boundaries_and_unknowns(self):
        for name, score, code in [('django', 7.9, 0), ('django', 8.0, 1),
                                  ('sqlparse', 8.9, 0), ('sqlparse', 9.0, 1),
                                  ('unknown', 8.0, 2), ('django', 'NaN', 2),
                                  ('django', float('nan'), 2), ('django', float('inf'), 2),
                                  ('django', True, 2), ('django', -1, 2), ('django', None, 2)]:
            with self.subTest(name=name, score=score):
                self.assertEqual(self.run_gate('sca', self.sca(name, score)), code)

    def test_sca_rejects_missing_extra_duplicate_and_wrong_inventories(self):
        for change in ('missing', 'extra', 'duplicate', 'type', 'cvss'):
            data = self.sca()
            if change == 'missing': data['Results'].pop()
            if change == 'extra': data['Results'][0]['Packages'].append({'Name': 'extra', 'Version': '1'})
            if change == 'duplicate': data['Results'].append(copy.deepcopy(data['Results'][0]))
            if change == 'type': data['Results'][0]['Type'] = 'unknown'
            if change == 'cvss': data['Results'][0]['Vulnerabilities'][0].pop('CVSS')
            self.assertEqual(self.run_gate('sca', data), 2)

    def test_duplicate_json_keys_are_rejected(self):
        path = self.root / 'bad.json'
        path.write_text('{"results": [1], "results": []}')
        with self.assertRaises(gate.GateFailure):
            gate.read_json(path)

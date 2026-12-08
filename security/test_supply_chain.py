import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security import sbom as sbom_module
from security.container_scan import image_gate
from security.sbom import validate


class SupplyChainTests(unittest.TestCase):
    def test_image_binding_and_critical_gate(self):
        image = 'sha256:' + 'a' * 64
        report = {'SchemaVersion': 2, 'ArtifactType': 'container_image', 'Metadata': {'ImageID': image},
                  'Results': [{'Packages': [{'Name': 'example'}], 'Vulnerabilities': []}]}
        self.assertEqual(image_gate(report, image), [])
        with self.assertRaises(ValueError):
            image_gate(report, 'sha256:' + 'b' * 64)
        report['Results'][0]['Vulnerabilities'] = [{'Severity': 'CRITICAL', 'VulnerabilityID': 'SYNTHETIC', 'PkgName': 'example'}]
        self.assertEqual(len(image_gate(report, image)), 1)
        report['Results'][0]['Vulnerabilities'][0]['Severity'] = 'UNKNOWN'
        self.assertEqual(image_gate(report, image), [])
        report['Results'][0]['Vulnerabilities'][0]['Severity'] = 'INVALID'
        with self.assertRaises(ValueError):
            image_gate(report, image)

    def test_sbom_schema_components_and_versions(self):
        sbom = {'bomFormat': 'CycloneDX', 'specVersion': '1.7', 'version': 1,
                'components': [{'type': 'library', 'name': 'django', 'version': '5.2.20',
                                'purl': 'pkg:pypi/django@5.2.20', 'bom-ref': 'django'}]}
        self.assertEqual(validate(sbom, {('django', '5.2.20')}), 1)
        for malformed in ({'bomFormat': 'CycloneDX', 'specVersion': '1.7', 'components': ['garbage']},
                          {**sbom, 'components': []}, {**sbom, 'specVersion': '1.6'}):
            with self.assertRaises(ValueError):
                validate(malformed, {('django', '5.2.20')})
        with self.assertRaises(ValueError):
            validate(sbom, {('django', '5.2.21')})

    def test_attest_binds_each_sbom_to_its_own_lockfile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'vapt').mkdir()
            (root / 'requirements.txt').write_text('django==5.2.20\n')
            (root / 'vapt/requirements.txt').write_text('flask==3.1.3\n')
            document = {'bomFormat': 'CycloneDX', 'specVersion': '1.7', 'version': 1,
                        'components': [{'type': 'library', 'name': 'flask', 'version': '3.1.3',
                                        'purl': 'pkg:pypi/flask@3.1.3', 'bom-ref': 'flask'}]}
            path = root / 'vapt-sbom.cdx.json'
            path.write_text(json.dumps(document))

            def only_flask(_sbom, expected, image=False):
                # Stand-in for the schema validator: accepts only the VAPT inventory.
                if expected != {('flask', '3.1.3')}:
                    raise ValueError('inventario distinto')
                return len(expected)

            with patch.object(sbom_module, 'ROOT', root), patch.object(sbom_module, 'validate', only_flask):
                proof = sbom_module.attest(path, 'a' * 40, requirements=root / 'vapt/requirements.txt')
                self.assertEqual(proof['requirements'], 'vapt/requirements.txt')
                # The same SBOM must not attest against the API lockfile.
                with self.assertRaises(ValueError):
                    sbom_module.attest(path, 'a' * 40)

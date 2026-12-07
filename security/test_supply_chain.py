import unittest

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

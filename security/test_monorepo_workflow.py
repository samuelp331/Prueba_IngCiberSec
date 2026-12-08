"""The single root pipeline covers every deliverable without changing the gated job set."""
from pathlib import Path
import unittest

import yaml

from security import review_gate

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    return yaml.safe_load((ROOT / '.github/workflows' / name).read_text(encoding='utf-8'))


def runs(job):
    return '\n'.join(step.get('run', '') for step in job['steps'])


class MonorepoWorkflowTests(unittest.TestCase):
    def test_job_names_match_the_trusted_gate_inventory(self):
        # review_gate.py runs from the default branch and rejects unknown job names, so new
        # deliverables must be added as steps of existing jobs, never as new jobs.
        ci, iac = load('test_build.yaml'), load('iac.yaml')
        names = {job['name'] for key, job in ci['jobs'].items() if key != 'iac'}
        names |= {ci['jobs']['iac']['name'] + ' / ' + iac['jobs']['validate']['name']}
        self.assertEqual(names, review_gate.JOBS)

    def test_no_duplicate_workflow_inside_deliverable_folders(self):
        self.assertEqual(list(ROOT.glob('vapt/.github/workflows/*')), [])
        self.assertEqual(list(ROOT.glob('detection-ir/.github/workflows/*')), [])

    def test_vapt_demo_is_exploited_and_remediated_in_tests_job(self):
        commands = runs(load('test_build.yaml')['jobs']['tests'])
        self.assertIn('--require-hashes -r vapt/requirements.txt', commands)
        self.assertIn('poc/run_all.py', commands)
        self.assertIn('SECURE_MODE=1', commands)
        self.assertIn('pytest', commands)
        self.assertIn('poc/bonus_findings.py', commands)
        for step in load('test_build.yaml')['jobs']['tests']['steps']:
            if '| tee' in step.get('run', ''):
                # Without pipefail, tee would hide a failing PoC or test run.
                self.assertEqual(step.get('shell'), 'bash')

    def test_sbom_artifact_includes_the_vapt_bill_of_materials(self):
        steps = load('test_build.yaml')['jobs']['sca']['steps']
        sbom = next(s for s in steps if s.get('name') == 'Publish CycloneDX SBOM of the successful build')
        self.assertIn('reports/vapt-sbom.cdx.json', sbom['with']['path'])
        self.assertIn('reports/vapt-sbom.cdx.provenance.json', sbom['with']['path'])

    def test_iac_job_scans_threat_intel_terraform_and_sigma_rules(self):
        job = load('iac.yaml')['jobs']['validate']
        commands = runs(job)
        self.assertIn('checkov -d detection-ir/threat-intel', commands.replace('"$checkov"', 'checkov'))
        self.assertIn('--require-hashes -r detection-ir/requirements.txt', commands)
        self.assertIn('detection-ir/check_sigma.py', commands)
        upload = next(s for s in job['steps'] if s.get('uses', '').startswith('actions/upload-artifact@'))
        self.assertIn('reports/iac/checkov-threat-intel.json', upload['with']['path'])
        self.assertIn('reports/iac/sigma.txt', upload['with']['path'])


if __name__ == '__main__':
    unittest.main()

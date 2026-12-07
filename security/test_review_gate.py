import io
import json
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from copy import deepcopy
from unittest.mock import Mock, patch

from security import review_gate as gate
from security.branch_protection import protection, configure

SHA = 'a' * 40
POLICY = {'owners': ['owner1', 'owner2'], 'required_approvals': 2,
          'protected_branches': ['main', 'develop'], 'required_check': 'security/merge-gate'}


class ReviewGateTests(unittest.TestCase):
    def reviews(self):
        return [{'id': i, 'user': {'login': name, 'type': 'User'}, 'state': 'APPROVED',
                 'commit_id': SHA, 'submitted_at': '2026-12-06T01:00:00Z'}
                for i, name in enumerate(POLICY['owners'], 1)]

    def test_two_authorized_current_people_excluding_author_and_requester(self):
        roles = {'owner1': 'write', 'owner2': 'admin'}
        approve = lambda reviews, author='author', requester='requester', permissions=roles: gate.approved_reviewers(
            reviews, POLICY, author, requester, SHA, permissions)
        self.assertEqual(len(approve(self.reviews())), 2)
        for kwargs in ({'author': 'owner1'}, {'requester': 'owner2'},
                       {'permissions': {'owner1': 'read', 'owner2': 'admin'}}):
            with self.assertRaises(gate.ReviewFailure):
                approve(self.reviews(), **kwargs)
        for field, value in [('commit_id', 'b' * 40), ('state', 'DISMISSED'), ('state', 'CHANGES_REQUESTED')]:
            reviews = self.reviews()
            reviews[1][field] = value
            with self.assertRaises(gate.ReviewFailure):
                approve(reviews)
        reviews = self.reviews()
        reviews.append({**reviews[0], 'id': 3, 'state': 'CHANGES_REQUESTED'})
        with self.assertRaises(gate.ReviewFailure):
            approve(reviews)
        with self.assertRaises(gate.ReviewFailure):
            approve([self.reviews()[0]] * 2)

    def test_jobs_fail_closed_and_wall_time_is_not_summed(self):
        jobs = [{'name': name, 'status': 'completed', 'conclusion': 'success',
                 'started_at': '2026-12-06T01:00:00Z', 'completed_at': '2026-12-06T01:05:00Z'} for name in gate.JOBS]
        gate.verify_jobs(jobs)
        self.assertEqual(gate.runtime_seconds(jobs), 300)
        for result in ('failure', 'skipped', 'cancelled', None):
            bad = deepcopy(jobs)
            bad[0]['conclusion'] = result
            with self.assertRaises(gate.ReviewFailure):
                gate.verify_jobs(bad)
        for bad in (jobs[:-1], jobs + [jobs[0]]):
            with self.assertRaises(gate.ReviewFailure):
                gate.verify_jobs(bad)

    def test_gate_own_check_run_is_not_counted_as_a_workflow_job(self):
        jobs = [{'name': name, 'status': 'completed', 'conclusion': 'success', 'runner_id': 1000,
                 'started_at': '2026-12-06T01:00:00Z', 'completed_at': '2026-12-06T01:05:00Z'} for name in gate.JOBS]
        own = {'name': POLICY['required_check'], 'status': 'in_progress', 'conclusion': None,
               'runner_id': None, 'started_at': '2026-12-06T01:06:00Z', 'completed_at': None}
        stale = {**own, 'status': 'completed', 'conclusion': 'stale', 'completed_at': '2026-12-06T02:00:00Z'}
        with self.assertRaises(gate.ReviewFailure):
            gate.runtime_seconds(jobs + [own])
        kept = gate.workflow_jobs(jobs + [own, stale], POLICY['required_check'])
        gate.verify_jobs(kept)
        self.assertEqual(gate.runtime_seconds(kept), 300)
        # A real job reusing the check name has a runner: it stays and the inventory rejects it.
        impostor = {**jobs[0], 'name': POLICY['required_check']}
        with self.assertRaises(gate.ReviewFailure):
            gate.verify_jobs(gate.workflow_jobs(jobs + [impostor], POLICY['required_check']))

    def test_artifacts_are_read_as_data_and_missing_reports_rejected(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as archive:
            archive.writestr('dast.json', json.dumps({'commit': SHA}))
            archive.writestr('../../never-execute.py', 'raise SystemExit(1)')
        self.assertEqual(gate.bounded_json_zip(data.getvalue(), ['dast.json'])['dast.json']['commit'], SHA)
        with self.assertRaises(KeyError):
            gate.bounded_json_zip(data.getvalue(), ['missing.json'])

    def test_expired_exception_revokes_only_matching_success(self):
        api = Mock()
        api.request.side_effect = [
            {'object': {'sha': SHA}}, {'tree': {'sha': SHA}},
            {'tree': [{'path': 'audit/break-glass/a/1.json'}]},
            {'head_sha': SHA, 'conclusion': 'success', 'id': 8}, {}]
        api.file.return_value = json.dumps({'check_id': 8, 'sha': SHA, 'expires_at': '2000-01-01T00:00:00+00:00'}).encode()
        gate.expire_exceptions(api)
        self.assertEqual(api.request.call_args.args[0:2], ('PATCH', 'check-runs/8'))
        self.assertEqual(api.request.call_args.args[2]['conclusion'], 'stale')

    def test_protection_requires_real_owners_before_mutation(self):
        payload = protection(POLICY, 15368)
        self.assertTrue(payload['enforce_admins'])
        self.assertEqual(payload['required_pull_request_reviews']['required_approving_review_count'], 2)
        # GitHub answers 422 when 'contexts' and 'checks' are both present; the check stays bound to its App.
        self.assertEqual(payload['required_status_checks'],
                         {'strict': True, 'checks': [{'context': 'security/merge-gate', 'app_id': 15368}]})
        api = Mock()
        api.request.return_value = {'permission': 'read'}
        with self.assertRaises(ValueError):
            configure(api, POLICY, 15368, apply=True)
        self.assertTrue(all(call.args[0] == 'GET' for call in api.request.call_args_list))

    def test_git_audit_is_append_only(self):
        api = Mock()
        gate.audit_commit(api, {'sha': SHA, 'run_id': 5, 'attempt': 1}, SHA)
        method, path, payload = api.request.call_args.args
        self.assertEqual(method, 'PUT')
        self.assertEqual(path, f'contents/audit/break-glass/{SHA}/5-1.json')
        self.assertNotIn('sha', payload)
        self.assertEqual(payload['branch'], 'security-audit')

    def test_exception_approvals_bind_reason_expiry_run_and_requester(self):
        policy = {**POLICY, 'break_glass_max_hours': 24}
        run = {'head_sha': SHA, 'id': 5, 'run_attempt': 1}
        inputs = {'exception_reason': 'Ejecucion lenta por descarga inicial de herramientas',
                  'expires_at': (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}
        _, marker = gate.exception_request(run, inputs, 'requester', policy)
        reviews = self.reviews()
        roles = dict.fromkeys(POLICY['owners'], 'write')
        with self.assertRaises(gate.ReviewFailure):
            gate.approved_reviewers(reviews, policy, 'author', 'requester', SHA, roles, marker)
        for review in reviews:
            review['body'] = marker
        self.assertEqual(len(gate.approved_reviewers(reviews, policy, 'author', 'requester', SHA, roles, marker)), 2)
        _, changed = gate.exception_request({**run, 'run_attempt': 2}, inputs, 'requester', policy)
        with self.assertRaises(gate.ReviewFailure):
            gate.approved_reviewers(reviews, policy, 'author', 'requester', SHA, roles, changed)
        with self.assertRaises(gate.ReviewFailure):
            gate.exception_request(run, {**inputs, 'expires_at': '2000-01-01T00:00:00Z'}, 'requester', policy)

    def test_exception_issue_and_audit_must_complete_before_success(self):
        policy = {**POLICY, 'break_glass_max_hours': 24, 'maximum_runtime_seconds': 1}
        run = {'head_sha': SHA, 'id': 5, 'run_attempt': 1, 'status': 'completed',
               'path': '.github/workflows/test_build.yaml', 'event': 'pull_request'}
        event = {'inputs': {'exception_reason': 'Ejecucion lenta por descarga inicial de herramientas',
                 'expires_at': (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}}
        _, marker = gate.exception_request(run, event['inputs'], 'requester', policy)
        reviews = [{**review, 'body': marker} for review in self.reviews()]
        jobs = [{'name': name, 'status': 'completed', 'conclusion': 'success',
                 'started_at': '2026-12-06T01:00:00Z', 'completed_at': '2026-12-06T01:05:00Z'} for name in gate.JOBS]
        pr = {'number': 1, 'state': 'open', 'head': {'sha': SHA}, 'base': {'ref': 'main'},
              'changed_files': 1, 'user': {'login': 'author'}}
        api = Mock()
        def pages(path, key=None):
            if '/jobs' in path: return jobs
            if path.endswith('/pulls'): return [pr]
            if path.endswith('/files'): return [{'filename': 'security/gate.py'}]
            if path.endswith('/reviews'): return reviews
            if path.endswith('/artifacts'): return [{'name': 'container-dast-5-1', 'expired': False, 'id': 10}]
            raise AssertionError(path)
        api.pages.side_effect = pages
        api.request.side_effect = lambda method, path, data=None: pr if path == 'pulls/1' else {'permission': 'write'}
        api.file.return_value = b'{}'
        image = 'sha256:' + 'c' * 64
        evidence = {'dast.json': {'commit': SHA, 'application_image_id': image},
                    'container.json': {'commit': SHA, 'passed': True, 'image_id': image},
                    'staging.json': {'commit': SHA, 'image_id': image}}
        calls = []
        def issue(*args):
            calls.append('issue')
            return {'html_url': 'https://github.com/example/repo/issues/1'}
        def audit(*args): calls.append('audit')
        with patch.dict('os.environ', GITHUB_ACTOR='requester', GITHUB_SHA_TRUSTED='b' * 40,
                        FLEETSEC_REVIEW_CHECK_ID='9'), patch.object(gate, 'bounded_json_zip', return_value=evidence), \
                patch.object(gate, 'operations', return_value=[]), patch.object(gate, 'publish'), \
                patch.object(gate, 'dast_check', return_value=[]), \
                patch.object(gate, 'critical_issue', side_effect=issue), patch.object(gate, 'audit_commit', side_effect=audit) as record:
            gate.evaluate(api, run, event, policy)
            self.assertEqual(calls, ['issue', 'audit'])
            record.side_effect = OSError('synthetic failure')
            with self.assertRaises(OSError):
                gate.evaluate(api, run, event, policy)
            jobs[0]['conclusion'] = 'skipped'
            calls.clear()
            with self.assertRaises(gate.ReviewFailure):
                gate.evaluate(api, run, event, policy)
            self.assertEqual(calls, [])

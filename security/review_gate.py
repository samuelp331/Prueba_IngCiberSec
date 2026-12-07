"""Trusted merge gate. This module must only execute from the protected default branch."""
import base64
from datetime import datetime, timezone, timedelta
import hashlib
import io
import json
import os
from pathlib import Path
import re
import zipfile
from urllib.error import HTTPError

import yaml

try:
    from .github_api import GitHub
    from .zap.issues import publish
    from .zap.gate import check as dast_check
    from .zap.coverage import operations
except ImportError:
    from github_api import GitHub
    from zap.issues import publish
    from zap.gate import check as dast_check
    from zap.coverage import operations

ROOT = Path(__file__).resolve().parents[1]
JOBS = {'Tests', 'SAST', 'SCA', 'Container and DAST', 'Secrets', 'IaC / Terraform validation', 'CI summary'}


class ReviewFailure(ValueError):
    """Only authored, non-sensitive diagnostics may be published to GitHub."""


def trusted_path(path):
    return path.startswith(('.github/', '.githooks/', 'security/', 'infra/')) or path in {
        'infra/evaluate.py', 'infra/build_rotation.py', 'requirements.txt', 'requirements.in',
        'requirements-dev.txt', 'requirements-dev.in', 'Dockerfile', '.dockerignore', '.gitignore'}


def approved_reviewers(reviews, policy, author, requester, sha, permissions, exception_marker=None):
    latest = {}
    for review in sorted(reviews, key=lambda r: (r.get('submitted_at') or '', r['id'])):
        if review['state'] in ('APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'):
            latest[review['user']['login'].lower()] = review
    owners = {name.lower() for name in policy['owners']}
    result = []
    for login, review in latest.items():
        if (login in owners and login not in {author.lower(), requester.lower()}
                and review['state'] == 'APPROVED' and review.get('commit_id') == sha
                and review['user'].get('type') == 'User'
                and (exception_marker is None or exception_marker in (review.get('body') or '').splitlines())
                and permissions.get(login) in ('write', 'maintain', 'admin')):
            result.append({'login': login, 'review_id': review['id'], 'commit': sha,
                           'submitted_at': review['submitted_at']})
    if len(result) < policy['required_approvals']:
        raise ReviewFailure('Faltan dos aprobaciones vigentes de owners autorizados distintos, sin autoaprobacion.')
    return sorted(result, key=lambda r: r['login'])


def exception_request(run, inputs, requester, policy):
    reason = inputs.get('exception_reason', '').strip()
    if not 20 <= len(reason) <= 500 or any(c in reason for c in ('`', '\n', '\r', '<', '>')):
        raise ReviewFailure('Se requiere motivo explicito del break-glass operativo.')
    expires = datetime.fromisoformat(inputs.get('expires_at', '').replace('Z', '+00:00'))
    now = datetime.now(timezone.utc)
    if expires.tzinfo is None or not now < expires <= now + timedelta(hours=policy['break_glass_max_hours']):
        raise ReviewFailure('Vigencia de excepcion invalida.')
    record = {'sha': run['head_sha'], 'run_id': run['id'], 'attempt': run['run_attempt'],
              'control': 'runtime-budget', 'reason': reason, 'requester': requester,
              'expires_at': expires.isoformat()}
    marker = 'fleetsec-break-glass:sha256:' + hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
    return record, marker


def workflow_jobs(jobs, required_check):
    # The gate posts its own check run with GITHUB_TOKEN on the same SHA, so GitHub lists it among
    # the CI run's jobs. It never has a runner; real workflow jobs always do, so none can hide here.
    return [job for job in jobs if not (job.get('name') == required_check and job.get('runner_id') is None)]


def runtime_seconds(jobs):
    parse = lambda value: datetime.fromisoformat(value.replace('Z', '+00:00'))
    if any(not job.get('started_at') or not job.get('completed_at') for job in jobs):
        raise ReviewFailure('Faltan tiempos reales de los jobs.')
    return (max(parse(j['completed_at']) for j in jobs) - min(parse(j['started_at']) for j in jobs)).total_seconds()


def verify_jobs(jobs):
    names = [job['name'] for job in jobs]
    if set(names) != JOBS or len(names) != len(JOBS):
        raise ReviewFailure('Jobs incompletos, duplicados o no reconocidos.')
    if any(job['status'] != 'completed' or job['conclusion'] != 'success' for job in jobs):
        raise ReviewFailure('Hay controles fallidos, cancelados u omitidos; no admiten break-glass.')


def bounded_json_zip(content, names):
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        entries = archive.infolist()
        if len(entries) > 20 or sum(f.file_size for f in entries) > 10 * 1024 * 1024:
            raise ReviewFailure('Artefacto excesivo.')
        if len({f.filename for f in entries}) != len(entries):
            raise ReviewFailure('Artefacto con entradas duplicadas.')
        # No extraction or execution of any artifact content.
        return {name: json.loads(archive.read(name)) for name in names}


def critical_issue(api, record):
    label = 'security/critical'
    from urllib.parse import quote
    try:
        api.request('GET', 'labels/' + quote(label, safe=''))
    except HTTPError as error:
        if error.code != 404:
            raise
        error.close()
        api.request('POST', 'labels', {'name': label, 'color': 'B60205'})
    return api.request('POST', 'issues', {
        'title': '[CRITICAL][break-glass] Excepcion temporal del presupuesto de ejecucion',
        'labels': [label], 'body': 'Excepcion operativa; todos los controles de seguridad aprobaron.\n\n'
        + '```json\n' + json.dumps(record, indent=2) + '\n```'})


def audit_commit(api, record, base_sha):
    branch = 'security-audit'
    try:
        api.request('GET', 'git/ref/heads/' + branch)
    except HTTPError as error:
        if error.code != 404:
            raise
        error.close()
        api.request('POST', 'git/refs', {'ref': 'refs/heads/' + branch, 'sha': base_sha})
    path = f"audit/break-glass/{record['sha']}/{record['run_id']}-{record['attempt']}.json"
    # No sha argument: an existing record cannot be silently overwritten.
    return api.request('PUT', 'contents/' + path, {
        'branch': branch, 'message': f"audit(break-glass): registrar ejecucion {record['run_id']}",
        'content': base64.b64encode((json.dumps(record, indent=2) + '\n').encode()).decode()})


def evaluate(api, run, event, policy):
    sha = run['head_sha']
    if not re.fullmatch(r'[0-9a-f]{40}', sha) or run.get('path', '').split('@')[0] != '.github/workflows/test_build.yaml':
        raise ReviewFailure('Workflow o SHA no autorizado.')
    if run['event'] not in ('push', 'pull_request', 'pull_request_review', 'workflow_dispatch') or run['status'] != 'completed':
        raise ReviewFailure('Ejecucion incompleta o trigger no permitido.')
    jobs = workflow_jobs(api.pages(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs", 'jobs'),
                         policy['required_check'])
    prs = api.pages('commits/' + sha + '/pulls')
    prs = [p for p in prs if p['state'] == 'open' and p['head']['sha'] == sha and p['base']['ref'] in policy['protected_branches']]
    approvals = []
    pr = None
    requester = os.environ.get('GITHUB_ACTOR', '')
    exception = None
    marker = None
    if runtime_seconds(jobs) > policy['maximum_runtime_seconds']:
        exception, marker = exception_request(run, event.get('inputs') or {}, requester, policy)
    if len(prs) > 1:
        raise ReviewFailure('Commit asociado a varios PR protegidos; revisar cada integracion por separado.')
    if prs:
        pr = api.request('GET', 'pulls/' + str(prs[0]['number']))
        files = api.pages(f"pulls/{pr['number']}/files")
        if len(files) != pr['changed_files']:
            raise ReviewFailure('Inventario de cambios del PR incompleto.')
        changed_policy = any(trusted_path(f['filename']) or trusted_path(f.get('previous_filename', '')) for f in files)
        if changed_policy or runtime_seconds(jobs) > policy['maximum_runtime_seconds']:
            reviews = api.pages(f"pulls/{pr['number']}/reviews")
            permissions = {name.lower(): api.request('GET', f'collaborators/{name}/permission')['permission'] for name in policy['owners']}
            approvals = approved_reviewers(reviews, policy, pr['user']['login'],
                                           requester if exception else '', sha, permissions, marker)
    else:
        # A branch without a PR may receive a CI result only if its policies match
        # the trusted default branch. Policy changes require reviewed PR metadata.
        def policy_tree(revision):
            commit = api.request('GET', 'git/commits/' + revision)
            tree = api.request('GET', 'git/trees/' + commit['tree']['sha'] + '?recursive=1')
            if tree.get('truncated'):
                raise ReviewFailure('Arbol Git incompleto.')
            return {x['path']: x['sha'] for x in tree['tree'] if x['type'] == 'blob' and trusted_path(x['path'])}
        if sha != os.environ['GITHUB_SHA_TRUSTED'] and policy_tree(sha) != policy_tree(os.environ['GITHUB_SHA_TRUSTED']):
            raise ReviewFailure('Los cambios de politica requieren un PR y dos owners autorizados.')

    artifacts = api.pages(f"actions/runs/{run['id']}/artifacts", 'artifacts')
    expected = f"container-dast-{run['id']}-{run['run_attempt']}"
    matches = [a for a in artifacts if a['name'] == expected and not a['expired']]
    if len(matches) != 1:
        raise ReviewFailure('Falta evidencia unica del intento actual.')
    archive = api.artifact(matches[0]['id'])
    digest = matches[0].get('digest')
    if digest and digest != 'sha256:' + hashlib.sha256(archive).hexdigest():
        raise ReviewFailure('Digest del artefacto incorrecto.')
    evidence = bounded_json_zip(archive, ('dast.json', 'container.json', 'staging.json'))
    summary, image, staging = evidence['dast.json'], evidence['container.json'], evidence['staging.json']
    if (any(d['commit'] != sha for d in (summary, image, staging)) or image.get('passed') is not True
            or summary.get('application_image_id') != image.get('image_id') or staging.get('image_id') != image.get('image_id')):
        raise ReviewFailure('Commit, imagen, staging y DAST no coinciden.')
    # Parse data from the PR, never import or execute its code.
    schema = yaml.safe_load(api.file('security/openapi.yaml', sha))
    severity = json.loads(api.file('security/zap/severity-evidence.json', sha))
    inventory = {f'{m} {p}' for m, p in operations(schema)}
    os.environ.update(GITHUB_SHA=sha, GITHUB_RUN_ID=str(run['id']))
    publish(summary, api=lambda method, path, data=None: api.request(method, path, data), schema=schema)
    if dast_check(summary, commit=sha, inventory=inventory, evidence=severity):
        raise ReviewFailure('El gate DAST confiable rechazo la evidencia.')
    verify_jobs(jobs)

    elapsed = runtime_seconds(jobs)
    if elapsed > policy['maximum_runtime_seconds']:
        if pr is None:
            raise ReviewFailure('Break-glass requiere un PR abierto para este SHA.')
        if api.request('GET', f'collaborators/{requester}/permission')['permission'] not in ('write', 'maintain', 'admin'):
            raise ReviewFailure('Solicitante no autorizado.')
        record = {**exception, 'pr': pr['number'], 'approval_marker': marker,
                  'approvals': approvals, 'seconds': elapsed,
                  'check_id': int(os.environ['FLEETSEC_REVIEW_CHECK_ID'])}
        issue = critical_issue(api, record)
        record['critical_issue'] = issue['html_url']
        audit_commit(api, record, os.environ['GITHUB_SHA_TRUSTED'])
    # Recheck head after API writes. Stale evidence must never approve a new revision.
    if pr and api.request('GET', f"pulls/{pr['number']}")['head']['sha'] != sha:
        raise ReviewFailure('El PR cambio durante la evaluacion.')
    if approvals:
        fresh = api.pages(f"pulls/{pr['number']}/reviews")
        current = approved_reviewers(fresh, policy, pr['user']['login'],
                                     requester if exception else '', sha, permissions, marker)
        if current != approvals:
            raise ReviewFailure('Las aprobaciones cambiaron durante la evaluacion.')
    return f'Todos los controles aprobaron. Tiempo real: {elapsed:.0f}s. SHA verificado.'


def expire_exceptions(api):
    try:
        reference = api.request('GET', 'git/ref/heads/security-audit')
    except HTTPError as error:
        if error.code == 404:
            error.close()
            return
        raise
    commit = api.request('GET', 'git/commits/' + reference['object']['sha'])
    tree = api.request('GET', 'git/trees/' + commit['tree']['sha'] + '?recursive=1')
    if tree.get('truncated'):
        raise ReviewFailure('Historial de excepciones incompleto.')
    now = datetime.now(timezone.utc)
    for item in tree['tree']:
        if item['path'].startswith('audit/break-glass/') and item['path'].endswith('.json'):
            record = json.loads(api.file(item['path'], 'security-audit'))
            if datetime.fromisoformat(record['expires_at']) <= now:
                check = api.request('GET', f"check-runs/{int(record['check_id'])}")
                if check['head_sha'] == record['sha'] and check.get('conclusion') == 'success':
                    api.request('PATCH', f"check-runs/{check['id']}", {'status': 'completed', 'conclusion': 'stale',
                        'output': {'title': 'Break-glass vencido', 'summary': 'La autorizacion temporal expiro; vuelva a validar el PR.'}})


def main():
    api = GitHub()
    policy = json.loads((ROOT / 'security/review-policy.json').read_text())
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    if os.environ.get('GITHUB_EVENT_NAME') == 'schedule':
        expire_exceptions(api)
        return 0
    run_id = event.get('workflow_run', {}).get('id') or (event.get('inputs') or {}).get('run_id')
    if not str(run_id).isdigit():
        raise ReviewFailure('Se requiere un run_id real.')
    run = api.request('GET', f'actions/runs/{int(run_id)}')
    candidates = api.pages('actions/workflows/test_build.yaml/runs?head_sha=' + run['head_sha'], 'workflow_runs')
    latest = max(candidates, key=lambda item: (item['run_number'], item['run_attempt']))
    if (run['id'], run['run_attempt']) != (latest['id'], latest['run_attempt']):
        print('Se omite una ejecucion antigua; solo se evalua el ultimo intento del SHA.')
        return 0
    check = api.request('POST', 'check-runs', {'name': policy['required_check'], 'head_sha': run['head_sha'],
                         'status': 'in_progress', 'details_url': run['html_url']})
    os.environ['FLEETSEC_REVIEW_CHECK_ID'] = str(check['id'])
    try:
        message = evaluate(api, run, event, policy)
        conclusion = 'success'
    except Exception as error:
        # Only authored ValueError messages are safe; HTTP details may carry credentials.
        message = str(error) if type(error) is ReviewFailure else 'Revision rechazada por error de API o evidencia incompleta.'
        conclusion = 'failure'
    api.request('PATCH', f"check-runs/{check['id']}", {'status': 'completed', 'conclusion': conclusion,
                'output': {'title': 'FleetSec: revision de integracion', 'summary': message}})
    print(message)
    return 0 if conclusion == 'success' else 1


if __name__ == '__main__':
    raise SystemExit(main())

"""Prepare protection payloads; changing GitHub requires an explicit --apply."""
import argparse
import json
from pathlib import Path
from urllib.parse import quote

try:
    from .github_api import GitHub
except ImportError:
    from github_api import GitHub

ROOT = Path(__file__).resolve().parents[1]


def protection(policy, app_id):
    if type(app_id) is not int or app_id <= 0:
        raise ValueError('Se requiere el ID real de la App que publica el check.')
    return {
        # Only 'checks': GitHub rejects payloads that also send the legacy 'contexts' list (HTTP 422).
        'required_status_checks': {'strict': True,
            'checks': [{'context': policy['required_check'], 'app_id': app_id}]},
        'enforce_admins': True,
        'required_pull_request_reviews': {'dismiss_stale_reviews': True,
            'require_code_owner_reviews': True, 'required_approving_review_count': 2,
            'require_last_push_approval': True},
        'restrictions': None, 'allow_force_pushes': False, 'allow_deletions': False,
        'required_conversation_resolution': True,
    }


def configure(api, policy, app_id, apply=False):
    payload = protection(policy, app_id)
    # Complete every preflight before the first mutation. Never invite users implicitly.
    for owner in policy['owners']:
        permission = api.request('GET', f'collaborators/{owner}/permission')
        if permission['permission'] not in ('write', 'maintain', 'admin'):
            raise ValueError('Los dos owners deben tener permiso real de escritura.')
    for branch in policy['protected_branches']:
        api.request('GET', 'branches/' + quote(branch, safe=''))
        owners = api.file('.github/CODEOWNERS', branch).decode()
        if not any(line.split() == ['*', *['@' + owner for owner in policy['owners']]]
                   for line in owners.splitlines()):
            raise ValueError('CODEOWNERS no coincide en una rama protegida.')
        api.file('.github/workflows/security_review.yaml', branch)
    if apply:
        for branch in policy['protected_branches']:
            path = 'branches/' + quote(branch, safe='') + '/protection'
            api.request('PUT', path, payload)
            actual = api.request('GET', path)
            reviews = actual['required_pull_request_reviews']
            if (not actual['enforce_admins']['enabled']
                    or not actual['required_status_checks']['strict']
                    or payload['required_status_checks']['checks'][0] not in actual['required_status_checks']['checks']
                    or any(reviews.get(k) != v for k, v in payload['required_pull_request_reviews'].items())
                    or actual['allow_force_pushes']['enabled'] or actual['allow_deletions']['enabled']
                    or not actual['required_conversation_resolution']['enabled']):
                raise ValueError('GitHub no confirma toda la proteccion solicitada.')
    return payload


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--app-id', type=int, required=True)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--preflight', action='store_true')
    args = parser.parse_args()
    policy = json.loads((ROOT / 'security/review-policy.json').read_text())
    try:
        result = (configure(GitHub(), policy, args.app_id, args.apply) if args.preflight or args.apply
                  else protection(policy, args.app_id))
        print(json.dumps(result, indent=2))
        print('Proteccion aplicada y verificada.' if args.apply else 'Vista previa; no se modifico GitHub.')
    except Exception:
        raise SystemExit('No se pudo completar la proteccion; revise permisos, owners, ramas y bootstrap.') from None

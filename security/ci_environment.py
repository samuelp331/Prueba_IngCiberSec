"""Generate and mask the test key before exposing it to later Actions steps."""
import os
import secrets

key = secrets.token_urlsafe(64)
if os.environ.get('GITHUB_ACTIONS') == 'true':
    print('::add-mask::' + key, flush=True)
with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as output:
    output.write('DJANGO_SECRET_KEY=' + key + '\n')

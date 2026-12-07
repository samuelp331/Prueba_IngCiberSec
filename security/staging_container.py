"""Start the scanned image as disposable staging, with credentials only in env."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[1]


def start():
    proof = json.loads((ROOT / 'reports/container.json').read_text())
    if proof['commit'] != os.environ['STAGING_COMMIT'] or proof['passed'] is not True:
        raise ValueError('La imagen no tiene un escaneo aprobado para este commit.')
    image_id = proof['image_id']
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('Identidad de imagen invalida.')
    name = 'fleetsec-staging-' + uuid.uuid4().hex
    env = dict(os.environ, STAGING_DB_PATH='/tmp/staging.sqlite3')
    command = ['docker', 'run', '--detach', '--name', name, '--read-only', '--cap-drop', 'ALL',
               '--security-opt', 'no-new-privileges', '--tmpfs', '/tmp:rw,nosuid,noexec,size=128m',
               '--publish', '127.0.0.1:8000:8000']
    for key in ('DJANGO_SETTINGS_MODULE', 'DJANGO_SECRET_KEY', 'STAGING_COMMIT', 'STAGING_DB_PATH',
                'STAGING_DAST_USERNAME', 'STAGING_DAST_PASSWORD'):
        command += ['-e', key]
    command += [image_id, 'sh', '-ec', 'python manage.py migrate --noinput && python manage.py seed_staging && '
                'exec gunicorn config.wsgi:application --bind 0.0.0.0:8000 --workers 1 --access-logfile - --error-logfile -']
    try:
        subprocess.run(command, env=env, check=True, capture_output=True, timeout=60)
        actual = json.loads(subprocess.check_output(['docker', 'inspect', name], text=True))[0]
        if actual['Image'] != image_id:
            raise ValueError('Staging ejecuto una imagen distinta.')
    except Exception:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True, timeout=30)
        raise
    state = {'name': name, 'image_id': image_id, 'commit': proof['commit']}
    (ROOT / 'reports/staging-container.json').write_text(json.dumps(state, indent=2) + '\n')
    values = {'ZAP_DOCKER_NETWORK': 'container:' + name, 'FLEETSEC_IMAGE_ID': image_id}
    os.environ.update(values)
    if os.environ.get('GITHUB_ENV'):
        with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as file:
            for key, value in values.items():
                file.write(f'{key}={value}\n')
    return state


def stop():
    path = ROOT / 'reports/staging-container.json'
    if path.exists():
        name = json.loads(path.read_text())['name']
        if not re.fullmatch(r'fleetsec-staging-[0-9a-f]{32}', name):
            raise ValueError('Nombre de contenedor invalido.')
        subprocess.run(['docker', 'rm', '-f', name], check=True, capture_output=True, timeout=30)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('start', 'stop'))
    try:
        (start if parser.parse_args().command == 'start' else stop)()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        raise SystemExit('Fallo del staging en contenedor; no se imprimen credenciales.') from None

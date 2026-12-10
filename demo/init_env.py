"""Prepara el entorno efímero de la demo: secretos aleatorios y SHA del checkout.

Lo ejecuta el servicio `demo-init` de docker-compose.yml antes que la API, para que
`docker compose up --build` funcione sin exportar variables. Escribe /run/demo/env
(solo lectura para el UID 10001 de la API) una vez por volumen y nunca imprime los secretos.

El SHA sale de STAGING_COMMIT si está definido; si no, se lee de .git montado en
/repo-git (HEAD, refs sueltas o packed-refs) sin necesitar git en la imagen.
"""
import os
from pathlib import Path
import re
import secrets
import sys

GIT = Path('/repo-git')
OUT = Path('/run/demo/env')
API_UID = 10001
SHA = re.compile(r'[0-9a-f]{40}')


def head_sha():
    override = os.environ.get('STAGING_COMMIT', '').strip()
    if override:
        return override
    head = (GIT / 'HEAD').read_text(encoding='utf-8').strip()
    if not head.startswith('ref: '):
        return head  # HEAD desacoplado
    ref = head[len('ref: '):]
    loose = GIT / ref
    if loose.is_file():
        return loose.read_text(encoding='utf-8').strip()
    packed = GIT / 'packed-refs'
    if packed.is_file():
        for line in packed.read_text(encoding='utf-8').splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == ref:
                return parts[0]
    return ''


def main():
    if OUT.is_file():
        # Un segundo `up` no recrea la API: regenerar secretos la dejaría con otra contraseña.
        # Para secretos nuevos: docker compose down -v.
        print('demo-init: entorno existente reutilizado (docker compose down -v lo regenera).')
        return 0
    try:
        commit = head_sha()
    except OSError:
        commit = ''
    if not SHA.fullmatch(commit):
        print('demo-init: no se pudo leer el SHA de .git; exporta STAGING_COMMIT=$(git rev-parse HEAD).')
        return 1
    values = {
        'STAGING_COMMIT': commit,
        'DJANGO_SECRET_KEY': secrets.token_urlsafe(64),
        'STAGING_DAST_PASSWORD': os.environ.get('STAGING_DAST_PASSWORD') or secrets.token_urlsafe(24),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    # token_urlsafe solo produce [A-Za-z0-9_-]: seguro dentro de comillas simples de sh.
    OUT.write_text(''.join(f"export {k}='{v}'\n" for k, v in values.items()), encoding='utf-8')
    # Dueño 10001 (API y demo-check); grupo root para que demo-init vea que ya existe.
    os.chown(OUT, API_UID, 0)
    os.chmod(OUT, 0o440)
    print(f'demo-init: entorno listo para el commit {commit[:12]} (secretos generados, no se muestran).')
    return 0


if __name__ == '__main__':
    sys.exit(main())

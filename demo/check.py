"""Verificación automática del entorno de demo (servicio `demo-check`).

Se ejecuta una vez, cuando api, vapt y vapt-secure están sanos, desde la imagen del VAPT
(que ya trae los PoC y `requests`). Comprueba:

  * API (Entregable 01): health con el SHA desplegado, 401 sin token y 200 con JWT real.
  * VAPT (Entregable 02): los 10 PoC explotan la app vulnerable (10/10) y ninguno la
    remediada (0/10).

Sale con código 0 solo si todo coincide. No imprime contraseñas ni tokens.
"""
import contextlib
import importlib
import io
import json
import os
import sys
import urllib.error
import urllib.request

API = 'http://api:8000'
TARGETS = {'vulnerable': ('http://vapt:5000', '/logs/vapt/app.log', 10),
           'remediada': ('http://vapt-secure:5000', '/logs/vapt-secure/app.log', 0)}
POCS = ['v01_sqli', 'v02_jwt', 'v03_ssrf', 'v04_xxe', 'v05_mass_assignment',
        'v06_path_traversal', 'v07_rate_limit', 'v08_pii_logging', 'v09_idor', 'v10_hardcoded_creds']


def secrets_env(path='/run/demo/env'):
    values = {}
    for line in open(path, encoding='utf-8'):
        key, _, value = line.removeprefix('export ').strip().partition('=')
        values[key] = value.strip("'")
    return values


def http(method, url, body=None, token=None):
    request = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None,
                                     # settings_staging solo admite localhost/127.0.0.1 en
                                     # ALLOWED_HOSTS; no se amplía para la demo.
                                     headers={'Content-Type': 'application/json', 'Host': 'localhost'})
    if token:
        request.add_header('Authorization', 'Bearer ' + token)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b'{}')
    except urllib.error.HTTPError as error:
        return error.code, {}


def check_api(env):
    status, health = http('GET', API + '/healthz/')
    anonymous, _ = http('GET', API + '/api/incidentes/')
    login, tokens = http('POST', API + '/api/token/',
                         {'username': 'dast-analista', 'password': env['STAGING_DAST_PASSWORD']})
    authorized, _ = http('GET', API + '/api/incidentes/', token=tokens.get('access'))
    ok = (status == 200 and health.get('commit') == env['STAGING_COMMIT']
          and anonymous == 401 and login == 200 and authorized == 200)
    print(f"[API] healthz={status} commit={health.get('commit', '')[:12]} | sin token={anonymous} "
          f"| login={login} | con JWT={authorized} -> {'OK' if ok else 'FALLO'}")
    return ok


def check_vapt(name, base, log, expected):
    exploited = []
    for poc in POCS:
        module = importlib.import_module('poc.' + poc)
        if poc == 'v08_pii_logging':
            module.LOG = log  # V08 lee el log del servidor: se comparte por volumen.
        with contextlib.redirect_stdout(io.StringIO()):
            if module.run(base):
                exploited.append(poc[:3])
    ok = len(exploited) == expected
    print(f"[VAPT {name}] explotados {len(exploited)}/10 (esperado {expected}/10) "
          f"{exploited if exploited and expected == 0 else ''}-> {'OK' if ok else 'FALLO'}")
    return ok


def main():
    sys.path.insert(0, '/app')
    os.chdir('/app')
    env = secrets_env()
    results = [check_api(env)] + [check_vapt(name, *target) for name, target in TARGETS.items()]
    print('=' * 60)
    print('Demo lista:' if all(results) else 'Demo con fallos:')
    print('  API staging      http://127.0.0.1:8000/healthz/  (usuario dast-analista)')
    print('  VAPT vulnerable  http://127.0.0.1:5000/')
    print('  VAPT remediada   http://127.0.0.1:5001/')
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())

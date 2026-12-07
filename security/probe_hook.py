"""Prove the actual Git hook blocks staged secrets, in a disposable repository."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def probe():
    with tempfile.TemporaryDirectory(prefix='fleetsec-hook-') as directory:
        root = Path(directory)
        (root / 'security').mkdir()
        (root / '.githooks').mkdir()
        for name in ('secrets_scan.py', 'tools.json', 'gitleaks.toml', 'secret-exceptions.json'):
            shutil.copyfile(ROOT / 'security' / name, root / 'security' / name)
        hook = root / '.githooks/pre-commit'
        shutil.copyfile(ROOT / '.githooks/pre-commit', hook)
        hook.chmod(hook.stat().st_mode | 0o111)
        env = dict(os.environ)
        for key in tuple(env):
            if key.startswith('GIT_'):
                del env[key]
        def git(*args, check=True):
            return subprocess.run(['git', *args], cwd=root, env=env, check=check,
                                  capture_output=True, timeout=240)
        git('init', '--quiet')
        git('config', 'user.name', 'Synthetic Hook Test')
        git('config', 'user.email', 'hook-test@example.invalid')
        git('config', 'core.hooksPath', '.githooks')
        path = root / 'probe.env'
        path.write_text('AWS_ACCESS_KEY_ID=' + 'AK' + 'IA' + 'AUDIT' + '0' * 11 + '\n')
        git('add', '--', 'probe.env')
        path.write_text('SAFE_EXAMPLE=true\n')
        rejected = git('commit', '-m', 'test: synthetic secret must be rejected', check=False)
        report = json.loads((root / 'reports/secrets.json').read_text())
        if rejected.returncode == 0 or report['passed'] or not report['findings']:
            raise ValueError('El hook no bloqueo los bytes secretos del indice.')
        if git('rev-parse', '--verify', 'HEAD', check=False).returncode == 0:
            raise ValueError('Se creo un commit que debia estar bloqueado.')
        git('add', '--', 'probe.env')
        git('commit', '-m', 'test: safe synthetic hook fixture')
        if not json.loads((root / 'reports/secrets.json').read_text())['passed']:
            raise ValueError('El hook no aprobo el caso seguro.')
        # Git objects on Windows may be read-only; TemporaryDirectory handles cleanup.
        print('Hook real: secreto staged bloqueado aunque el worktree sea seguro; commit seguro aprobado.')


if __name__ == '__main__':
    probe()

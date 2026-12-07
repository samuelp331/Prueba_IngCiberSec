"""Install only this repository's versioned hook; never modify global Git config."""
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
hook = root / '.githooks/pre-commit'
if not hook.is_file():
    raise SystemExit('Falta el hook versionado.')
hook.chmod(hook.stat().st_mode | 0o111)
subprocess.run(['git', 'config', '--local', 'core.hooksPath', '.githooks'], cwd=root, check=True)
print('Hook pre-commit instalado para este repositorio. Requiere Python y Docker.')

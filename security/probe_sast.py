"""Real Semgrep regression probes, confined to disposable source copies."""
from pathlib import Path
import shutil
import tempfile

try:
    from . import ci_scan, gate
except ImportError:
    import ci_scan
    import gate

ROOT = Path(__file__).resolve().parents[1]


def probe():
    previous = ci_scan.ROOT, gate.ROOT
    try:
        with tempfile.TemporaryDirectory(prefix='fleetsec-sast-probe-') as directory:
            root = Path(directory)
            for name in ('config', 'fleetsec', 'security/semgrep'):
                shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns('__pycache__'))
            shutil.copyfile(ROOT / 'security/sast-exceptions.json', root / 'security/sast-exceptions.json')
            ci_scan.ROOT = gate.ROOT = root
            path = root / 'config/probe.py'
            path.write_text('from django.utils.safestring import mark_safe\ndef example(value):\n    return mark_safe(value)  # nosemgrep\n')
            if ci_scan.scan('sast') != 1:
                raise ValueError('Un comentario inline eludio SAST.')
            (root / '.semgrepignore').write_text('config/probe.py\n')
            if ci_scan.scan('sast') != 2:
                raise ValueError('Una exclusion de archivo eludio el inventario SAST.')
            path.unlink()
            if ci_scan.scan('sast') != 0:
                raise ValueError('El caso seguro no aprobo SAST.')
            print('Semgrep real: nosem bloqueado, exclusion detectada y fuentes seguras aprobadas.')
    finally:
        ci_scan.ROOT, gate.ROOT = previous


if __name__ == '__main__':
    probe()

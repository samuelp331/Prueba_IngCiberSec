"""Real Gitleaks smoke tests; all credential-shaped values are synthetic and ephemeral."""
import base64
import json
from pathlib import Path
import tempfile

try:
    from .secrets_scan import scan_directory
except ImportError:
    from secrets_scan import scan_directory


def main():
    encode = lambda value: base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip('=')
    fixtures = {
        'aws': ('fleetsec-aws-access-key', 'AK' + 'IA' + 'AUDIT' + '0' * 11),
        'jwt': ('fleetsec-jwt', '.'.join((encode({'alg': 'HS256', 'typ': 'JWT'}),
                                        encode({'sub': 'synthetic-audit-only'}), 'synthetic_signature_never_signed'))),
        'database': ('fleetsec-db-password', 'DB_' + 'PASSWORD = "' + 'SYNTHETIC-NOT-A-CREDENTIAL' + '"'),
    }
    with tempfile.TemporaryDirectory(prefix='fleetsec-secret-probe-') as directory:
        root = Path(directory)
        for name, (rule, value) in fixtures.items():
            folder = root / name
            folder.mkdir()
            (folder / 'fixture.txt').write_text(value + ' # gitleaks:allow\n', encoding='utf-8')
            output = root / (name + '.json')
            if scan_directory(folder, output) != 1:
                raise ValueError('El detector no bloqueo un secreto sintetico.')
            report = json.loads(output.read_text())
            if rule not in {f['rule'] for f in report['findings']} or value in output.read_text():
                raise ValueError('Regla ausente o reporte sin redaccion.')
        clean = root / 'clean'
        clean.mkdir()
        (clean / 'ok.txt').write_text('DB_PASSWORD = os.environ["DB_PASSWORD"]\n')
        if scan_directory(clean, root / 'clean.json') != 0:
            raise ValueError('El ejemplo seguro fue rechazado.')
    print('Gitleaks real: AWS, JWT y BD bloqueados; caso seguro aprobado; sin secretos publicados.')


if __name__ == '__main__':
    main()

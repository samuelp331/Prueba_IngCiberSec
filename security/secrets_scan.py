"""Gitleaks with immutable tool, explicit scope, no inline bypasses and safe reports."""
import argparse
from datetime import date
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def scan_directory(source, output, *, repository=None, commit_range=None):
    image = json.loads((ROOT / 'security/tools.json').read_text())['gitleaks']
    with tempfile.TemporaryDirectory(prefix='fleetsec-gitleaks-') as directory:
        private = Path(directory)
        (private / 'empty-ignore').write_text('')
        command = ['docker', 'run', '--rm', '--network', 'none', '--cap-drop', 'ALL']
        if hasattr(os, 'getuid'):
            # Sin CAP_DAC_OVERRIDE, root no puede leer ni escribir los temporales 0700 del
            # runner Linux; se ejecuta con el UID/GID del dueño en vez de devolver capacidades.
            command += ['--user', f'{os.getuid()}:{os.getgid()}', '-e', 'HOME=/tmp']
        command += ['-v', str(source.resolve()) + ':/scan:ro',
                   '-v', str((ROOT / 'security/gitleaks.toml').resolve()) + ':/policy.toml:ro',
                   '-v', str(private.resolve()) + ':/out', image,
                   'git' if repository else 'dir', '/scan', '--config', '/policy.toml',
                   '--redact=100', '--ignore-gitleaks-allow', '--gitleaks-ignore-path', '/out/empty-ignore',
                   '--report-format', 'json', '--report-path', '/out/raw.json',
                   '--no-banner', '--log-level', 'error', '--max-decode-depth', '2', '--timeout', '180']
        if repository:
            # Push: todo el historial alcanzable. PR: solo los commits nuevos del rango.
            command += ['--log-opts=' + (commit_range or 'HEAD')]
        result = subprocess.run(command, capture_output=True, timeout=210)
        # Never print tool stderr: even failed tools may contain scanned material.
        report = private / 'raw.json'
        findings = json.loads(report.read_text(encoding='utf-8')) if report.exists() else None
        if result.returncode not in (0, 1) or not isinstance(findings, list):
            raise ValueError('Gitleaks no produjo un analisis completo.')
        if bool(findings) != (result.returncode == 1):
            raise ValueError('El codigo de salida no coincide con el informe Gitleaks.')
        exceptions = json.loads((ROOT / 'security/secret-exceptions.json').read_text(encoding='utf-8'))
        approved = set()
        for item in exceptions:
            if any(not isinstance(item.get(key), str) or not item[key].strip()
                   for key in ('fingerprint', 'reason', 'date', 'reviewer')):
                raise ValueError('Excepcion de secretos invalida.')
            if date.fromisoformat(item['date']) > date.today() or item['fingerprint'] in approved:
                raise ValueError('Excepcion duplicada o de fecha futura.')
            approved.add(item['fingerprint'])
        active = [f for f in findings if f['Fingerprint'] not in approved]
        scope = ('commits ' + commit_range if commit_range else 'history reachable from HEAD') if repository else 'provided snapshot'
        safe = {'complete': True, 'scope': scope,
                'tool': image, 'passed': not active, 'documented_false_positives': len(findings) - len(active),
                'findings': [{'rule': f['RuleID'], 'file': f['File'], 'line': f['StartLine'],
                              'commit': f.get('Commit', ''), 'fingerprint': f['Fingerprint']} for f in active]}
        output = Path(output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(safe, indent=2) + '\n', encoding='utf-8')
        print(f"Gitleaks: {len(active)} hallazgos activos; {len(findings) - len(active)} falsos positivos documentados.")
        return 0 if safe['passed'] else 1


def staged_snapshot(directory, repository=ROOT):
    names = subprocess.check_output(['git', 'diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z'], cwd=repository)
    count = 0
    for raw in names.split(b'\0'):
        if not raw:
            continue
        name = raw.decode('utf-8')
        path = (directory / name).resolve()
        if not path.is_relative_to(directory.resolve()):
            raise ValueError('Ruta staged invalida.')
        data = subprocess.check_output(['git', 'show', ':' + name], cwd=repository)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        count += 1
    return count


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--staged', action='store_true')
    parser.add_argument('--directory', type=Path)
    parser.add_argument('--output', type=Path, default=ROOT / 'reports/secrets.json')
    parser.add_argument('--range', dest='commit_range', help='BASE_SHA..HEAD_SHA de un pull request')
    args = parser.parse_args(argv)
    if args.commit_range and not re.fullmatch(r'[0-9a-f]{40}\.\.[0-9a-f]{40}', args.commit_range):
        print('Rango de commits invalido.')
        return 2
    try:
        if args.staged:
            with tempfile.TemporaryDirectory(prefix='fleetsec-index-') as directory:
                path = Path(directory)
                if not staged_snapshot(path):
                    return 0
                return scan_directory(path, args.output)
        if args.commit_range and args.directory:
            print('--range solo aplica al historial Git.')
            return 2
        return scan_directory(args.directory or ROOT, args.output, repository=None if args.directory else ROOT,
                              commit_range=args.commit_range)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('Secret scan rechazado: herramienta, inventario o informe invalido.')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

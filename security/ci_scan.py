"""Run immutable SAST/SCA tools; publish summaries without source snippets or secrets."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

try:
    from . import gate
    from .sbom import attest
except ImportError:
    import gate
    from sbom import attest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = json.loads((ROOT / 'security/tools.json').read_text())


def scan(kind):
    output = ROOT / 'reports'
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='fleetsec-scan-') as directory:
        private = Path(directory)
        raw = private / 'report.json'
        image = TOOLS['semgrep' if kind == 'sast' else 'trivy']
        source = ROOT
        if kind == 'sast':
            gate.sast_inventory()
            # A source-only snapshot avoids traversing local virtualenvs, caches and Git history.
            # Include exclusion files; the gate still requires every Python source to be scanned.
            source = private / 'source'
            source.mkdir()
            for folder in ('config', 'fleetsec'):
                shutil.copytree(ROOT / folder, source / folder, ignore=shutil.ignore_patterns('__pycache__'))
            shutil.copytree(ROOT / 'security/semgrep', source / 'security/semgrep')
            for filename in ('.gitignore', '.semgrepignore'):
                if (ROOT / filename).exists():
                    shutil.copyfile(ROOT / filename, source / filename)
        name = 'fleetsec-' + kind + '-' + uuid.uuid4().hex
        command = ['docker', 'run', '--rm', '--name', name, '-v', str(source) + ':/src:ro',
                   '-v', str(private) + ':/out', '-w', '/src', '-e', 'HOME=/tmp']
        if kind == 'sast':
            command += ['--network', 'none', '-e', 'SEMGREP_ENABLE_VERSION_CHECK=0', image,
                        'semgrep', 'scan', '--config', 'security/semgrep/fleetsec.yaml',
                        '--no-rewrite-rule-ids', '--disable-nosem', '--strict', '--metrics=off',
                        '--json', '--output', '/out/report.json', 'config', 'fleetsec']
        else:
            for name, file in [('runtime', 'requirements.txt'), ('development', 'requirements-dev.txt'),
                               ('vapt', 'vapt/requirements.txt')]:
                destination = private / name
                destination.mkdir()
                shutil.copyfile(ROOT / file, destination / 'requirements.txt')
            cache = ROOT / '.security-cache/trivy'
            cache.mkdir(parents=True, exist_ok=True)
            command += ['-v', str(cache) + ':/cache', image, 'fs', '--cache-dir', '/cache',
                        '--scanners', 'vuln', '--list-all-pkgs', '--ignorefile', '/dev/null',
                        '--format', 'json', '--output', '/out/report.json', '/out']
        try:
            result = subprocess.run(command, capture_output=True, timeout=360)
        finally:
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True, timeout=30)
        if result.returncode != 0 or not raw.is_file():
            raise ValueError('El analizador no termino correctamente.')
        data = gate.read_json(raw)
        code = gate.main([kind, str(raw)])
        if code == 2:
            return code
        if kind == 'sast':
            safe = {'version': data['version'], 'errors': [], 'skipped_rules': data['skipped_rules'],
                    'paths': data['paths'], 'results': [
                        {**{k: f[k] for k in ('check_id', 'path', 'start', 'end')},
                         'extra': {'severity': f['extra']['severity']}} for f in data['results']]}
        else:
            safe = {'SchemaVersion': 2, 'Trivy': data.get('Trivy'), 'Results': []}
            for row in data['Results']:
                safe['Results'].append({**{k: row[k] for k in ('Target', 'Class', 'Type')},
                    'Packages': [{k: p[k] for k in ('Name', 'Version')} for p in row['Packages']],
                    'Vulnerabilities': [{k: v[k] for k in ('PkgName', 'InstalledVersion', 'VulnerabilityID', 'CVSS')}
                                        for v in row.get('Vulnerabilities', [])]})
            # The runtime SBOM is produced only for a build that passed the SCA gate.
            # One SBOM per deployable: the FleetSec API and the VAPT demo app (Entregable 02).
            sboms = [('runtime', 'sbom.cdx.json', ROOT / 'requirements.txt'),
                     ('vapt', 'vapt-sbom.cdx.json', ROOT / 'vapt/requirements.txt')]
            for _, filename, _ in sboms:
                path = output / filename
                for stale in (path, path.with_suffix('.provenance.json')):
                    stale.unlink(missing_ok=True)
            if code == 0:
                for folder, filename, requirements in sboms:
                    path = output / filename
                    sbom_command = ['docker', 'run', '--rm', '-v', str(private) + ':/out', image,
                                    'fs', '--format', 'cyclonedx', '--output', '/out/' + filename, '/out/' + folder]
                    subprocess.run(sbom_command, check=True, capture_output=True, timeout=120)
                    shutil.copyfile(private / filename, path)
                    attest(path, os.environ.get('SOURCE_SHA') or os.environ['GITHUB_SHA'], requirements=requirements)
        (output / f'{kind}.json').write_text(json.dumps(safe, indent=2) + '\n', encoding='utf-8')
        return code


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('kind', choices=('sast', 'sca'))
    try:
        result = scan(parser.parse_args().kind)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('Analisis rechazado: error de herramienta o evidencia incompleta.')
        result = 2
    raise SystemExit(result)

"""Build, inspect and scan exactly one local image; never publish it implicitly."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

try:
    from .container_policy import check
    from .sbom import attest
except ImportError:
    from container_policy import check
    from sbom import attest

ROOT = Path(__file__).resolve().parents[1]


def archive_config_id(path, image_id):
    """Bind Docker's manifest/index identity to Trivy's image-configuration digest."""
    with tarfile.open(path, 'r') as archive:
        manifests = json.load(archive.extractfile('manifest.json'))
        if len(manifests) != 1:
            raise ValueError('El archivo debe contener una unica imagen.')
        config = archive.extractfile(manifests[0]['Config']).read(4 * 1024 * 1024)
        config_id = 'sha256:' + hashlib.sha256(config).hexdigest()
        def refers_to_config(digest, depth=0):
            if depth > 4 or not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
                return False
            data = archive.extractfile('blobs/sha256/' + digest.split(':')[1]).read(4 * 1024 * 1024)
            if 'sha256:' + hashlib.sha256(data).hexdigest() != digest:
                return False
            manifest = json.loads(data)
            return manifest.get('config', {}).get('digest') == config_id or any(
                refers_to_config(item['digest'], depth + 1) for item in manifest.get('manifests', [])
                if 'manifest' in item.get('mediaType', '') or 'index' in item.get('mediaType', ''))
        if image_id != config_id and not refers_to_config(image_id):
            raise ValueError('El archivo exportado no corresponde a la imagen construida.')
        return config_id


def image_gate(report, image_id):
    if report.get('SchemaVersion') != 2 or report.get('ArtifactType') != 'container_image':
        raise ValueError('Informe de imagen invalido.')
    if report.get('Metadata', {}).get('ImageID') != image_id:
        raise ValueError('Trivy analizo otra imagen.')
    results = report.get('Results')
    if not isinstance(results, list) or not results or not any(r.get('Packages') for r in results):
        raise ValueError('Escaneo de imagen sin inventario.')
    critical = []
    for row in results:
        for finding in row.get('Vulnerabilities', []):
            severity = finding.get('Severity')
            if severity not in ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'):
                raise ValueError('Severidad de imagen invalida.')
            if severity == 'CRITICAL':
                critical.append({'id': finding['VulnerabilityID'], 'package': finding['PkgName']})
    return critical


def execute(commit, *, existing_image=None):
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('Commit invalido.')
    bases = check((ROOT / 'Dockerfile').read_text(encoding='utf-8'))
    tag = existing_image or 'fleetsec:ci'
    if not existing_image:
        subprocess.run(['docker', 'build', '--build-arg', 'VCS_REF=' + commit, '-t', tag, '.'], cwd=ROOT, check=True, timeout=360)
    inspected = json.loads(subprocess.check_output(['docker', 'image', 'inspect', tag], text=True))[0]
    image_id = inspected['Id']
    if inspected['Config'].get('Labels', {}).get('org.opencontainers.image.revision') != commit:
        raise ValueError('La imagen no corresponde al commit indicado.')
    if inspected['Config'].get('User') != '10001:10001':
        raise ValueError('La imagen debe usar el usuario sin privilegios.')
    output = ROOT / 'reports'
    output.mkdir(exist_ok=True)
    tool = json.loads((ROOT / 'security/tools.json').read_text())['trivy']
    cache = ROOT / '.security-cache/trivy'
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='fleetsec-image-') as directory:
        private = Path(directory)
        subprocess.run(['docker', 'save', '-o', str(private / 'image.tar'), image_id], check=True, capture_output=True, timeout=120)
        config_id = archive_config_id(private / 'image.tar', image_id)
        prefix = ['docker', 'run', '--rm', '-v', str(private) + ':/work', '-v', str(cache) + ':/cache', tool,
                  'image', '--input', '/work/image.tar', '--cache-dir', '/cache', '--ignorefile', '/dev/null']
        subprocess.run([*prefix, '--scanners', 'vuln', '--list-all-pkgs', '--format', 'json',
                        '--output', '/work/image.json'], check=True, capture_output=True, timeout=360)
        report = json.loads((private / 'image.json').read_text(encoding='utf-8'))
        # Diagnostic contains identities only, never full image metadata/environment.
        (output / 'image-identity.json').write_text(json.dumps({
            'image_manifest_or_index': image_id, 'expected_config': config_id, 'observed_config': report.get('Metadata', {}).get('ImageID'),
            'schema': report.get('SchemaVersion'), 'type': report.get('ArtifactType')}, indent=2))
        critical = image_gate(report, config_id)
        findings = [{'id': f['VulnerabilityID'], 'package': f['PkgName'], 'severity': f['Severity']}
                    for row in report['Results'] for f in row.get('Vulnerabilities', [])]
        sbom = output / 'image-sbom.cdx.json'
        for stale in (sbom, sbom.with_suffix('.provenance.json')):
            stale.unlink(missing_ok=True)
        if not critical:
            # The image SBOM describes only an image that passed the CRITICAL gate.
            subprocess.run([*prefix, '--format', 'cyclonedx', '--output', '/work/image-sbom.cdx.json'],
                           check=True, capture_output=True, timeout=120)
            sbom.write_bytes((private / 'image-sbom.cdx.json').read_bytes())
            attest(sbom, commit, image_id=image_id)
    proof = {'commit': commit, 'image_id': image_id, 'image_config_digest': config_id, 'bases': bases, 'tool': tool,
             'complete': True, 'passed': not critical, 'critical': critical, 'findings': findings,
             'unrated': sum(f['severity'] == 'UNKNOWN' for f in findings),
             'requirements_sha256': hashlib.sha256((ROOT / 'requirements.txt').read_bytes()).hexdigest()}
    (output / 'container.json').write_text(json.dumps(proof, indent=2) + '\n', encoding='utf-8')
    if os.environ.get('GITHUB_ENV'):
        with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as file:
            file.write('FLEETSEC_IMAGE_ID=' + image_id + '\n')
    print(f'Imagen verificada: {image_id}; CRITICAL: {len(critical)}.')
    return 1 if critical else 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--commit', default=os.environ.get('SOURCE_SHA') or os.environ.get('GITHUB_SHA'))
    parser.add_argument('--existing-image')
    args = parser.parse_args()
    try:
        code = execute(args.commit, existing_image=args.existing_image)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('Imagen rechazada: construccion, herramienta o evidencia invalida.')
        code = 2
    raise SystemExit(code)

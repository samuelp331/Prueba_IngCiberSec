"""Offline CycloneDX validation and commit/image/package correspondence."""
import argparse
import hashlib
import json
from pathlib import Path
import re

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from packaging.utils import canonicalize_name
try:
    from .gate import locked_packages
except ImportError:
    from gate import locked_packages

ROOT = Path(__file__).resolve().parents[1]


def validate(sbom, expected, *, image=False):
    if not isinstance(sbom, dict) or sbom.get('specVersion') != '1.7':
        raise ValueError('SBOM requiere CycloneDX 1.7.')
    registry = Registry()
    schemas = {}
    for path in (ROOT / 'security/schemas').glob('*.json'):
        schema = json.loads(path.read_text(encoding='utf-8'))
        schemas[path.name] = schema
        resource = Resource.from_contents(schema)
        for scheme in ('http', 'https'):
            registry = registry.with_resource(f'{scheme}://cyclonedx.org/schema/{path.name}', resource)
    validator = Draft7Validator(schemas['bom-1.7.schema.json'], registry=registry,
                               format_checker=Draft7Validator.FORMAT_CHECKER)
    if any(validator.iter_errors(sbom)):
        raise ValueError('SBOM no cumple el esquema oficial.')
    packages = {(canonicalize_name(c['name']), c['version']) for c in sbom.get('components', [])
                if c.get('purl', '').startswith('pkg:pypi/') and c.get('version')}
    if not expected or not expected <= packages or (not image and packages != expected):
        raise ValueError('SBOM no corresponde al inventario Python esperado.')
    refs = [c['bom-ref'] for c in sbom.get('components', []) if 'bom-ref' in c]
    if len(refs) != len(set(refs)):
        raise ValueError('Componentes SBOM duplicados.')
    return len(packages)


def attest(path, commit, *, image_id=None, requirements=None):
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('SHA de origen invalido.')
    if image_id is not None and not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('Digest de imagen invalido.')
    path = Path(path)
    sbom = json.loads(path.read_text(encoding='utf-8'))
    requirements = Path(requirements or ROOT / 'requirements.txt')
    expected = locked_packages(requirements)
    count = validate(sbom, expected, image=image_id is not None)
    proof = {'commit': commit, 'image_id': image_id, 'python_packages': count,
             'requirements': requirements.resolve().relative_to(ROOT.resolve()).as_posix(),
             'requirements_sha256': hashlib.sha256(requirements.read_bytes()).hexdigest(),
             'sbom_sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'schema_valid': True}
    path.with_suffix('.provenance.json').write_text(json.dumps(proof, indent=2) + '\n', encoding='utf-8')
    return proof


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('sbom')
    parser.add_argument('--commit', required=True)
    parser.add_argument('--image-id')
    args = parser.parse_args()
    attest(args.sbom, args.commit, image_id=args.image_id)
    print('SBOM validado y vinculado al origen.')

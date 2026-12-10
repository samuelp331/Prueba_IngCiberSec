"""Validate every Sigma rule with pySigma against a pinned MITRE ATT&CK release.

    python detection-ir/check_sigma.py [--attack-file enterprise-attack.json]

Equivalent to ``sigma check`` (all 32 pySigma validators, parse and condition
errors, correlation references), but deterministic: ATT&CK tags are validated
against v20.1, whose STIX bundle must match the pinned SHA-256. Without
--attack-file the bundle is downloaded from the immutable release tag.
Exit code 0 only when there are no errors and no validation issues.
"""
import argparse
import hashlib
from pathlib import Path
import sys
import tempfile
import urllib.request

import sigma.data.mitre_attack as mitre_attack
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaError
from sigma.validation import SigmaValidator
from sigma.validators.core import validators

ROOT = Path(__file__).resolve().parent
RULES = ROOT / 'sigma'
ATTACK_VERSION = 'v20.1'
ATTACK_URL = ('https://raw.githubusercontent.com/mitre-attack/attack-stix-data/refs/tags/'
              f'{ATTACK_VERSION}/enterprise-attack/enterprise-attack.json')
ATTACK_SHA256 = '539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5'
EXPECTED_RULES = 4  # detecciones con alerta; la regla base de la correlación no cuenta


def pinned_attack(path, workdir):
    if path is None:
        path = Path(workdir) / 'enterprise-attack.json'
        with urllib.request.urlopen(ATTACK_URL, timeout=120) as response:  # noqa: S310 - fixed https URL
            path.write_bytes(response.read())
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    if digest != ATTACK_SHA256:
        raise SystemExit(f'ATT&CK {ATTACK_VERSION}: SHA-256 inesperado ({digest}).')
    mitre_attack.set_cache_dir(str(Path(workdir) / 'cache'))
    # pySigma abre con open() todo lo que no empiece por http(s): ruta local, no file://.
    mitre_attack.set_url(str(Path(path).resolve()))


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--attack-file', type=Path)
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix='sigma-check-', ignore_cleanup_errors=True) as workdir:
        pinned_attack(args.attack_file, workdir)
        files = sorted(RULES.glob('*.yml'))
        collection = SigmaCollection.load_ruleset([str(f) for f in files], collect_errors=True)
        problems = [f'error: {e}' for e in collection.errors]
        for rule in collection.rules:
            problems += [f'error: {rule.title}: {e}' for e in getattr(rule, 'errors', [])]
        try:
            collection.resolve_rule_references()
        except SigmaError as error:
            problems.append(f'error: referencia de correlacion: {error}')
        validator = SigmaValidator(validators.values())
        rules = [r for r in collection.rules if not isinstance(r, SigmaCorrelationRule)]
        problems += [f'issue: {type(i).__name__}: {i}' for i in validator.validate_rules(rules)]
        correlations = [r for r in collection.rules if isinstance(r, SigmaCorrelationRule)]
        alerting = [r for r in rules if r.level is None or r.level.name.lower() != 'informational'] + correlations
        print(f'Archivos: {len(files)} | reglas: {len(rules)} | correlaciones: {len(correlations)} '
              f'| detecciones con alerta: {len(alerting)} | ATT&CK {ATTACK_VERSION} ({ATTACK_SHA256[:12]})')
        if len(alerting) < EXPECTED_RULES:
            problems.append(f'error: se esperaban al menos {EXPECTED_RULES} detecciones con alerta')
        for problem in problems:
            print(problem)
        print('Sigma: OK, 0 errores y 0 issues.' if not problems else f'Sigma: {len(problems)} problemas.')
        return 0 if not problems else 1


if __name__ == '__main__':
    sys.exit(main())

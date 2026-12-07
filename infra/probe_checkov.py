"""Exercise the real Checkov loader against disposable unsafe/safe Terraform."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def probe(command):
    fixtures = []
    expected = set()
    for style in ('aws_security_group', 'aws_default_security_group', 'aws_security_group_rule', 'aws_vpc_security_group_ingress_rule'):
        for label, protocol, start, end in [('ssh', 'tcp', 22, 22), ('rdp', 'tcp', 3389, 3389),
                                            ('range', 'tcp', 20, 3400), ('all', '-1', None, None), ('safe', 'tcp', 443, 443)]:
            name = style + '_' + label
            ports = '' if start is None else f'from_port = {start}\n to_port = {end}\n'
            if style in ('aws_security_group', 'aws_default_security_group'):
                body = f'ingress {{\n protocol = "{protocol}"\n {ports} cidr_blocks = ["0.0.0.0/0"]\n }}'
            elif style == 'aws_security_group_rule':
                body = f'type = "ingress"\n protocol = "{protocol}"\n {ports} cidr_blocks = ["0.0.0.0/0"]'
            else:
                body = f'ip_protocol = "{protocol}"\n {ports} cidr_ipv4 = "0.0.0.0/0"'
            fixtures.append(f'resource "{style}" "{name}" {{\n {body}\n }}')
            if label != 'safe':
                expected.add(style + '.' + name)
    with tempfile.TemporaryDirectory(prefix='fleetsec-checkov-probe-') as directory:
        path = Path(directory) / 'main.tf'
        path.write_text('\n'.join(fixtures), encoding='utf-8')
        run = subprocess.run([*command, '-d', directory, '--framework', 'terraform', '--check', 'CKV_FLEETSEC_1',
                              '--external-checks-dir', str(ROOT / 'infra/checks/checkov'), '--skip-download', '-o', 'json'],
                             capture_output=True, text=True, encoding='utf-8', timeout=120)
        report = json.loads(run.stdout)
        failed = {row['resource'] for row in report['results']['failed_checks']}
        if (run.returncode != 1 or failed != expected or len(report['results']['passed_checks']) != 4
                or report['results']['skipped_checks'] or report['results']['parsing_errors']):
            raise ValueError('Checkov no bloqueo exactamente las 16 reglas inseguras o no aprobo las 4 seguras.')
    return {'tool': 'Checkov', 'unsafe_blocked': 16, 'safe_passed': 4, 'scanner_exit_code': 1, 'status': 'PASS'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--checkov-script')
    args = parser.parse_args()
    command = [sys.executable, args.checkov_script] if args.checkov_script else ['checkov']
    print(json.dumps(probe(command)))

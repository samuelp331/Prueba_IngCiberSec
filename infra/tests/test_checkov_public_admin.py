import unittest

from checkov.common.models.enums import CheckResult
from infra.checks.checkov.NoPublicAdmin import NoPublicAdmin


class PublicAdminTests(unittest.TestCase):
    def test_every_resource_style_blocks_exact_ranges_and_all_protocols(self):
        for kind in ('aws_security_group', 'aws_default_security_group', 'aws_security_group_rule', 'aws_vpc_security_group_ingress_rule'):
            check = NoPublicAdmin()
            check.entity_type = kind
            for start, end, protocol in ((22, 22, 'tcp'), (3389, 3389, 'tcp'), (20, 30, 'tcp'), (3000, 4000, 'tcp'), (None, None, '-1')):
                rule = {'cidr_blocks': [['0.0.0.0/0']], 'protocol': [protocol]}
                if start is not None:
                    rule.update(from_port=[start], to_port=[end])
                conf = {'ingress': [rule]} if kind in ('aws_security_group', 'aws_default_security_group') else rule
                with self.subTest(kind=kind, start=start, end=end):
                    self.assertEqual(check.scan_resource_conf(conf), CheckResult.FAILED)

    def test_private_and_public_https_pass_but_unknown_ports_fail(self):
        check = NoPublicAdmin()
        check.entity_type = 'aws_vpc_security_group_ingress_rule'
        rule = {'cidr_ipv4': ['0.0.0.0/0'], 'ip_protocol': ['tcp'], 'from_port': [443], 'to_port': [443]}
        self.assertEqual(check.scan_resource_conf(rule), CheckResult.PASSED)
        rule['from_port'] = ['${var.port}']
        self.assertEqual(check.scan_resource_conf(rule), CheckResult.FAILED)
        rule['cidr_ipv4'] = ['10.0.0.0/8']
        self.assertEqual(check.scan_resource_conf(rule), CheckResult.PASSED)

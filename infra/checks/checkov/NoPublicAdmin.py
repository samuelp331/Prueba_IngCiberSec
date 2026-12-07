from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck


def scalar(value, default=None):
    if isinstance(value, list):
        return value[0] if len(value) == 1 else default
    return value if value is not None else default


class NoPublicAdmin(BaseResourceCheck):
    def __init__(self):
        super().__init__(name='Block public SSH/RDP, including port ranges and all protocols',
                         id='CKV_FLEETSEC_1', categories=(CheckCategories.NETWORKING,),
                         supported_resources=('aws_security_group', 'aws_default_security_group',
                                              'aws_security_group_rule', 'aws_vpc_security_group_ingress_rule'))

    def scan_resource_conf(self, conf):
        if scalar(conf.get('type')) == 'egress':
            return CheckResult.PASSED
        rules = conf.get('ingress', []) if self.entity_type in ('aws_security_group', 'aws_default_security_group') else [conf]
        for rule in rules:
            if not isinstance(rule, dict):
                return CheckResult.FAILED
            cidrs = []
            for key in ('cidr_ipv4', 'cidr_ipv6', 'cidr_blocks', 'ipv6_cidr_blocks'):
                value = rule.get(key, [])
                while isinstance(value, list) and len(value) == 1 and isinstance(value[0], list):
                    value = value[0]
                # Terraform plan JSON includes null for unused optional source fields.
                cidrs.extend(cidr for cidr in (value if isinstance(value, list) else [value]) if cidr is not None)
            if any(not isinstance(cidr, str) or '${' in cidr for cidr in cidrs):
                return CheckResult.FAILED
            if not {'0.0.0.0/0', '::/0'} & set(cidrs):
                continue
            protocol = str(scalar(rule.get('ip_protocol', rule.get('protocol')), '-1'))
            if protocol == '-1':
                return CheckResult.FAILED
            start, end = scalar(rule.get('from_port')), scalar(rule.get('to_port'))
            if type(start) is not int or type(end) is not int:
                return CheckResult.FAILED
            if any(start <= port <= end for port in (22, 3389)):
                return CheckResult.FAILED
        return CheckResult.PASSED


check = NoPublicAdmin()

import copy
import json
import os
import subprocess
from pathlib import Path
import unittest

from infra.checks.controls import evaluate, identity_policies, permission_errors, values
from infra.checks.metric_filters import filter_failures, matches


class BaselineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = json.loads(Path(os.environ.get("FLEETSEC_PLAN", "infra/.work/plan.json")).read_text(encoding="utf-8-sig"))
        cls.policies = identity_policies()

    def test_real_plan_and_identity_policies(self):
        self.assertEqual(evaluate(self.plan, self.policies), [])

    def mutated(self, kind, change, code, predicate=lambda r: True):
        plan = copy.deepcopy(self.plan)
        resource = next(r for r in plan["resource_changes"] if r["type"] == kind and predicate(r))
        change(resource["change"]["after"])
        self.assertIn(code, {f["control"] for f in evaluate(plan, self.policies)})

    def test_negative_open_ipv4_and_ipv6_ingress_and_egress(self):
        for kind in ["aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"]:
            for field, cidr in [("cidr_ipv4", "0.0.0.0/0"), ("cidr_ipv6", "::/0")]:
                with self.subTest(kind=kind, field=field):
                    self.mutated(kind, lambda v: v.update({field: cidr}), "SG_OPEN")

    def test_negative_default_security_group(self):
        self.mutated("aws_default_security_group", lambda v: v.update(egress=[{"cidr_blocks": ["0.0.0.0/0"]}]), "SG_DEFAULT_DENY")

    def test_negative_rds(self):
        for field, value in [("publicly_accessible", True), ("storage_encrypted", False), ("multi_az", False)]:
            with self.subTest(field=field):
                self.mutated("aws_db_instance", lambda v: v.update({field: value}), "RDS_PRIVATE_ENCRYPTED_HA")

    def test_negative_password(self):
        for field, value in [("minimum_password_length", 13), ("max_password_age", 91), ("max_password_age", 0), ("password_reuse_prevention", 23)]:
            with self.subTest(field=field, value=value):
                self.mutated("aws_iam_account_password_policy", lambda v: v.update({field: value}), "IAM_PASSWORD")

    def test_negative_retention(self):
        for field, value in [("mode", "GOVERNANCE"), ("days", 0), ("days", 364)]:
            self.mutated("aws_s3_bucket_object_lock_configuration", lambda v: v["rule"][0]["default_retention"][0].update({field: value}), "AUDIT_RETENTION")

    def test_negative_missing_bucket_controls(self):
        for kind in ["aws_s3_bucket_versioning", "aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_public_access_block"]:
            plan = copy.deepcopy(self.plan)
            removed = next(r for r in plan["resource_changes"] if r["type"] == kind)
            plan["resource_changes"].remove(removed)
            self.assertIn("BUCKET_ATTACHMENTS", {f["control"] for f in evaluate(plan)})

    def test_negative_missing_tls_policy(self):
        self.mutated("aws_s3_bucket_policy", lambda v: v.update(policy=json.dumps({"Statement": []})), "S3_TLS")

    def test_negative_missing_lock_and_waf_association(self):
        for kind in ["aws_s3_bucket_object_lock_configuration", "aws_wafv2_web_acl_association"]:
            plan = copy.deepcopy(self.plan)
            plan["resource_changes"] = [r for r in plan["resource_changes"] if r["type"] != kind]
            self.assertIn("RESOURCE_PRESENT", {f["control"] for f in evaluate(plan)})

    def test_negative_kms_rotation(self):
        for field, value in [("enable_key_rotation", False), ("rotation_period_in_days", 730)]:
            self.mutated("aws_kms_key", lambda v: v.update({field: value}), "CMK_ROTATION")

    def test_negative_unused_kms(self):
        plan = copy.deepcopy(self.plan)
        resources = plan["configuration"]["root_module"]["module_calls"]["baseline"]["module"]["resources"]
        next(r for r in resources if r["type"] == "aws_db_instance")["expressions"]["kms_key_id"] = {"constant_value": "alias/aws/rds"}
        self.assertIn("CMK_USE", {f["control"] for f in evaluate(plan)})

    def test_negative_kms_principal(self):
        def mutate(v):
            p = json.loads(v["policy"])
            p["Statement"][0]["Principal"] = {"AWS": "*"}
            v["policy"] = json.dumps(p)
        self.mutated("aws_kms_key", mutate, "KMS_PRINCIPAL")

    def test_negative_kms_alias_management_lockout(self):
        def mutate(v):
            p = json.loads(v["policy"])
            for statement in p["Statement"]:
                statement["Action"] = [action for action in statement["Action"] if action != "kms:CreateAlias"]
            v["policy"] = json.dumps(p)
        self.mutated("aws_kms_key", mutate, "KMS_ALIAS_ADMIN", lambda r: ".aws_kms_key.service[" in r["address"])

    def test_negative_identity_permission_expansion(self):
        for action in ["ecr:*", "iam:CreateUser", "*"]:
            policies = copy.deepcopy(self.policies)
            policies["aws_iam_role_policy.execution"]["Statement"][0]["Action"].append(action)
            self.assertTrue(permission_errors(policies))

    def test_negative_auth_limit_and_window(self):
        for field, value in [("limit", 1001), ("evaluation_window_sec", 60)]:
            def mutate(v):
                values(v, "rate_based_statement")[0][0][field] = value
            self.mutated("aws_wafv2_web_acl", mutate, "AUTH_RATE")

    def test_cloudfront_overwrites_spoofed_client_ip(self):
        code = next(r["change"]["after"]["code"] for r in self.plan["resource_changes"] if r["type"] == "aws_cloudfront_function")
        event = {"viewer": {"ip": "203.0.113.9"}, "request": {"headers": {"x-fleetsec-client-ip": {"value": "192.0.2.123"}}}}
        script = code + "\nprocess.stdout.write(JSON.stringify(handler(" + json.dumps(event) + ")));"
        result = subprocess.run(["node", "-e", script], check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(result.stdout)["headers"]["x-fleetsec-client-ip"]["value"], "203.0.113.9")

    def test_negative_origin_access(self):
        self.mutated("aws_lb_listener", lambda v: v["default_action"][0].update(type="forward"), "ORIGIN_ACCESS")

    def test_negative_secret_rotation(self):
        self.mutated("aws_secretsmanager_secret_rotation", lambda v: v["rotation_rules"][0].update(automatically_after_days=31), "SECRET_ROTATION")

    def test_negative_geo_countries(self):
        self.mutated("aws_wafv2_web_acl", lambda v: values(v, "country_codes")[0].append("RU"), "GEO_COUNTRIES")

    def test_negative_managed_rule_count(self):
        def mutate(v):
            rule = next(r for r in v["rule"] if r["name"] == "AWSManagedRulesCommonRuleSet")
            rule["override_action"] = [{"count": [{}], "none": []}]
        self.mutated("aws_wafv2_web_acl", mutate, "WAF_BLOCK")

    def test_negative_unapproved_count_override(self):
        def add_count(v):
            rule = next(r for r in v["rule"] if r["name"] == "AWSManagedRulesCommonRuleSet")
            overrides = values(rule, "rule_action_override")[0]
            overrides.append({"name": "CrossSiteScripting_BODY", "action_to_use": copy.deepcopy(overrides[0]["action_to_use"])})
        self.mutated("aws_wafv2_web_acl", add_count, "WAF_COUNT_ALLOWLIST")

        def allow_instead(v):
            rule = next(r for r in v["rule"] if r["name"] == "AWSManagedRulesCommonRuleSet")
            values(rule, "rule_action_override")[0][0]["action_to_use"][0]["allow"] = [{}]
        self.mutated("aws_wafv2_web_acl", allow_instead, "WAF_COUNT_ALLOWLIST")

    def test_negative_region_missing(self):
        plan = copy.deepcopy(self.plan)
        plan["resource_changes"] = [r for r in plan["resource_changes"] if not (r["type"] == "aws_guardduty_detector" and r["change"]["after"]["region"] == "us-west-2")]
        self.assertIn("REGIONAL_COVERAGE", {f["control"] for f in evaluate(plan)})

    def test_negative_malware_protection_missing(self):
        plan = copy.deepcopy(self.plan)
        plan["resource_changes"] = [r for r in plan["resource_changes"] if not (
            r["type"] == "aws_guardduty_detector_feature" and r["change"]["after"]["name"] == "EBS_MALWARE_PROTECTION"
            and r["change"]["after"]["region"] == "us-west-2")]
        self.assertIn("MALWARE_PROTECTION", {f["control"] for f in evaluate(plan)})

    def test_negative_root_access_key_rule_missing(self):
        plan = copy.deepcopy(self.plan)
        plan["resource_changes"] = [r for r in plan["resource_changes"] if not (
            r["type"] == "aws_config_config_rule" and r["change"]["after"]["source"][0]["source_identifier"] == "IAM_ROOT_ACCESS_KEY_CHECK")]
        self.assertIn("CONFIG_RULES", {f["control"] for f in evaluate(plan)})

    def test_positive_and_negative_metric_events(self):
        self.assertEqual(filter_failures(self.plan), [])

    def test_negative_blind_alarm_filter(self):
        plan = copy.deepcopy(self.plan)
        for resource in plan["resource_changes"]:
            if resource["type"] == "aws_cloudwatch_log_metric_filter":
                resource["change"]["after"]["pattern"] = '{ $.eventName = "NeverOccurs" }'
        self.assertEqual(len(filter_failures(plan)), 6)

    def test_filter_rejects_unknown_grammar(self):
        with self.assertRaises(ValueError):
            matches('{ $.eventName =~ /anything/ }', {})


if __name__ == "__main__":
    unittest.main()

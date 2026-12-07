"""Fail-closed evaluation of the real plan plus its configuration reference graph.

Unknown ARNs are checked through Terraform's configuration references, never replaced
with fabricated values. This proves wiring, not IAM authorization or AWS operation.
"""
import ast
import json
from pathlib import Path
import re

import hcl2

ROOT = Path(__file__).resolve().parents[2]
# Individually justified COUNT overrides (infra/README.md, docs/SUPPRESSIONS.md).
WAF_COUNT_ALLOWLIST = ("SizeRestrictions_BODY",)


def flatten_config(module, prefix=""):
    result = {prefix + r["address"]: r for r in module.get("resources", [])}
    for name, call in module.get("module_calls", {}).items():
        result.update(flatten_config(call["module"], prefix + "module." + name + "."))
    return result


def values(node, key):
    result = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == key:
                result.append(v)
            result.extend(values(v, key))
    elif isinstance(node, list):
        for item in node:
            result.extend(values(item, key))
    return result


def identity_policies(root=ROOT):
    policies = {}
    for path in (root / "modules/security-baseline").rglob("*.tf"):
        with path.open(encoding="utf-8") as source:
            parsed = hcl2.load(source)
        for resource in parsed.get("resource", []):
            for kind, names in resource.items():
                if kind not in {"aws_iam_role_policy", "aws_iam_policy"}:
                    continue
                for name, config in names.items():
                    raw = config["policy"][0]
                    if not (raw.startswith("${jsonencode(") and raw.endswith(")}")):
                        raise ValueError(f"Unrecognized identity policy: {name}")
                    policies[f"{kind}.{name}"] = ast.literal_eval(raw[13:-2])
    return policies


def permission_errors(policies):
    errors = []
    # These AWS actions have no resource-level authorization. Any expansion fails.
    wildcard_actions = {
        ("aws_iam_role_policy.execution", "EcrAuthorizationOnly"): {"ecr:GetAuthorizationToken"},
        ("aws_iam_role_policy.rotation", "LambdaVpcNetwork"): {"ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"},
    }
    for address, policy in policies.items():
        for statement in policy["Statement"]:
            if statement.get("Effect") != "Allow":
                continue
            actions = statement.get("Action", [])
            actions = actions if isinstance(actions, list) else [actions]
            resources = statement.get("Resource", [])
            resources = resources if isinstance(resources, list) else [resources]
            principal = statement.get("Principal", {})
            if "NotAction" in statement or "NotResource" in statement or not actions or not resources:
                errors.append(address + ": negative/absent permission scope")
            if any("*" in action for action in actions):
                errors.append(address + ": wildcard action")
            if "*" in resources and set(actions) != wildcard_actions.get((address, statement.get("Sid"))):
                errors.append(address + ": unapproved global resource")
            if principal == "*" or (isinstance(principal, dict) and "*" in str(principal.get("AWS", ""))):
                errors.append(address + ": global principal")
    return errors


def evaluate(plan, policies=None):
    resources = {r["address"]: r for r in plan.get("resource_changes", []) if r["mode"] == "managed"}
    config = flatten_config(plan["configuration"]["root_module"])
    failures = []

    def require(ok, control, address="baseline"):
        if not ok:
            failures.append({"control": control, "resource": address})

    def selected(kind):
        return [(a, r["change"]["after"]) for a, r in resources.items() if r["type"] == kind]

    def refs(address, field=None):
        normalized = re.sub(r'\[[^\]]+\]', '', address)
        expr = config.get(normalized, {}).get("expressions", {})
        if field:
            expr = expr.get(field, {})
        return sum(values(expr, "references"), [])

    def wired(address, field, target):
        return any(target in ref for ref in refs(address, field))

    required = {"aws_iam_account_password_policy", "aws_db_instance", "aws_kms_key",
                "aws_s3_bucket_object_lock_configuration", "aws_ecs_service", "aws_cloudtrail",
                "aws_wafv2_web_acl_association", "aws_cloudfront_distribution", "aws_guardduty_malware_protection_plan"}
    for kind in required:
        require(bool(selected(kind)), "RESOURCE_PRESENT", kind)
    for a, v in selected("aws_iam_account_password_policy"):
        require(v["minimum_password_length"] >= 14 and 0 < v["max_password_age"] <= 90 and v["password_reuse_prevention"] >= 24, "IAM_PASSWORD", a)
    for a, v in selected("aws_db_instance"):
        require(v["publicly_accessible"] is False and v["storage_encrypted"] is True and v["multi_az"] is True, "RDS_PRIVATE_ENCRYPTED_HA", a)
        require(v["backup_retention_period"] >= 7, "RDS_BACKUP", a)
        require(wired(a, "kms_key_id", 'aws_kms_key.service["rds"]'), "CMK_USE", a)
        require(wired(a, "db_subnet_group_name", "aws_db_subnet_group.data") and wired(a, "vpc_security_group_ids", 'aws_security_group.service["data"]'), "RDS_DATA_NETWORK", a)
        require(v["manage_master_user_password"] is True and v.get("password") is None, "NO_TERRAFORM_PASSWORD", a)
    for a, v in selected("aws_db_parameter_group"):
        p = {p["name"]: p["value"] for p in v["parameter"]}
        require(p.get("rds.force_ssl") == "1" and p.get("log_connections") == "1", "POSTGRES_TLS_LOGGING", a)
    for a, v in selected("aws_kms_key"):
        require(v["enable_key_rotation"] is True and v["rotation_period_in_days"] == 365, "CMK_ROTATION", a)
        policy = json.loads(v.get("policy") or "{}")
        statements = policy.get("Statement", [])
        require(bool(statements), "KMS_POLICY", a)
        for s in statements:
            principal = s.get("Principal", {})
            require(principal != "*" and "*" not in str(principal.get("AWS", "")), "KMS_PRINCIPAL", a)
            require(not any("*" in action for action in s.get("Action", [])), "KMS_ACTION", a)
        require(any("kms:PutKeyPolicy" in s.get("Action", []) and s.get("Principal", {}).get("AWS") for s in statements), "KMS_ADMIN_RECOVERY", a)
        if ".aws_kms_key.service[" in a:
            require(any({"kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias"}.issubset(s.get("Action", [])) and s.get("Principal", {}).get("AWS") for s in statements), "KMS_ALIAS_ADMIN", a)
    for a, v in selected("aws_s3_bucket_object_lock_configuration"):
        retention = v["rule"][0]["default_retention"][0]
        require(retention["mode"] == "COMPLIANCE" and retention.get("days") == 365, "AUDIT_RETENTION", a)
    bucket_keys = {a.split('["')[-1].removesuffix('"]') for a, _ in selected("aws_s3_bucket")}
    require(bucket_keys == {"audit", "telemetry", "uploads", "access", "alb", "cdn"}, "BUCKET_SCOPE")
    for kind in ["aws_s3_bucket_public_access_block", "aws_s3_bucket_versioning", "aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_ownership_controls", "aws_s3_bucket_policy", "aws_s3_bucket_notification"]:
        require({a.split('["')[-1].removesuffix('"]') for a, _ in selected(kind)} == bucket_keys, "BUCKET_ATTACHMENTS", kind)
        for a, _ in selected(kind):
            require(wired(a, None, "each.value") or wired(a, None, "aws_s3_bucket.main"), "BUCKET_REFERENCE", a)
    require({a.split('["')[-1].removesuffix('"]') for a, _ in selected("aws_s3_bucket_logging")} == bucket_keys - {"access"}, "LOGGING_NO_CYCLES")
    for a, _ in selected("aws_s3_bucket_logging"):
        require(wired(a, "target_bucket", 'aws_s3_bucket.main["access"]'), "LOGGING_NO_CYCLES", a)
    for a, v in selected("aws_s3_bucket_ownership_controls"):
        require(v["rule"][0]["object_ownership"] == ("BucketOwnerPreferred" if a.endswith('["cdn"]') else "BucketOwnerEnforced"), "BUCKET_OWNERSHIP", a)
    for a, v in selected("aws_s3_bucket_policy"):
        policy = json.loads(v.get("policy") or "{}")
        require(any(s.get("Effect") == "Deny" and s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") == "false" for s in policy.get("Statement", [])), "S3_TLS", a)
    for a, v in selected("aws_s3_bucket_public_access_block") + selected("aws_s3_account_public_access_block"):
        require(all(v[k] is True for k in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]), "S3_PUBLIC_BLOCK", a)
    for a, v in selected("aws_s3_bucket_versioning"):
        require(v["versioning_configuration"][0]["status"] == "Enabled", "S3_VERSIONING", a)
    for a, v in selected("aws_s3_bucket_lifecycle_configuration"):
        require(any(t["days"] == 180 and t["storage_class"] == "GLACIER" for rule in v["rule"] for t in rule["transition"]), "S3_ARCHIVE", a)
    for a, v in selected("aws_s3_bucket_server_side_encryption_configuration"):
        for rule in v["rule"]:
            encryption = rule["apply_server_side_encryption_by_default"][0]
            exempt = a.endswith('["access"]') or a.endswith('["alb"]')
            require(encryption["sse_algorithm"] == ("AES256" if exempt else "aws:kms"), "S3_ENCRYPTION", a)
            if not exempt:
                require(wired(a, None, 'aws_kms_key.service["s3"]'), "CMK_USE", a)
    for kind in ["aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule", "aws_security_group_rule"]:
        for a, v in selected(kind):
            cidrs = [v.get("cidr_ipv4"), v.get("cidr_ipv6"), *v.get("cidr_blocks", []), *v.get("ipv6_cidr_blocks", [])]
            require("0.0.0.0/0" not in cidrs and "::/0" not in cidrs, "SG_OPEN", a)
    for a, v in selected("aws_security_group") + selected("aws_default_security_group"):
        for direction in ["ingress", "egress"]:
            require(not v.get(direction), "SG_DEFAULT_DENY", a)
    for kind, group in [("aws_lb", "alb"), ("aws_ecs_service", "app"), ("aws_db_instance", "data"), ("aws_lambda_function", "rotation")]:
        require(any(wired(a, None, f'aws_security_group.service["{group}"]') for a, _ in selected(kind)), "SG_ATTACHMENTS", group)
    require(any(wired(a, None, 'aws_security_group.service["endpoints"]') for a, v in selected("aws_vpc_endpoint") if v["vpc_endpoint_type"] == "Interface"), "SG_ATTACHMENTS", "endpoints")
    layers = {}
    for a, v in selected("aws_subnet"):
        layers.setdefault(v["tags"]["Layer"], set()).add(v["availability_zone"])
        require(not v["map_public_ip_on_launch"], "SUBNET_NO_PUBLIC_IP", a)
    require(set(layers) == {"public", "app", "data"} and all(len(x) >= 2 for x in layers.values()), "THREE_LAYERS_TWO_AZ")
    for a, v in selected("aws_route"):
        require(wired(a, "route_table_id", 'aws_route_table.layer["public"]'), "PRIVATE_ROUTES", a)
    for a, v in selected("aws_network_acl_rule"):
        require(v["cidr_block"] in {"10.42.10.0/24", "10.42.11.0/24"} and v["rule_action"] == "allow", "DATA_NACL", a)
        require((v["from_port"], v["to_port"]) == ((1024, 65535) if v["egress"] else (5432, 5432)), "DATA_NACL_REPLY", a)
    require({v["log_destination_type"] for _, v in selected("aws_flow_log")} == {"s3", "cloud-watch-logs"}, "DUAL_FLOW_LOGS")
    for a, v in selected("aws_ecs_task_definition"):
        require(wired(a, "execution_role_arn", 'aws_iam_role.service["execution"]') and wired(a, "task_role_arn", 'aws_iam_role.service["task"]'), "ECS_ROLE_SEPARATION", a)
        require(wired(a, "container_definitions", "aws_secretsmanager_secret.app.arn"), "ECS_SECRET", a)
    for a, v in selected("aws_ecs_cluster"):
        require(wired(a, None, 'aws_kms_key.service["ecs"]'), "CMK_USE", a)
    rotations = selected("aws_secretsmanager_secret_rotation")
    require(len(rotations) == 2 and all(v["rotation_rules"][0]["automatically_after_days"] == 30 for _, v in rotations), "SECRET_ROTATION")
    require(any(wired(a, "rotation_lambda_arn", "aws_lambda_function.rotation.arn") for a, _ in rotations), "ROTATION_MECHANISM")
    for a, v in selected("aws_cloudtrail"):
        require(v["is_multi_region_trail"] and v["enable_log_file_validation"] and v["enable_logging"], "CLOUDTRAIL", a)
        require(any(e["read_write_type"] == "All" and e["include_management_events"] for e in v["event_selector"]), "CLOUDTRAIL_EVENTS", a)
        require(wired(a, "kms_key_id", 'aws_kms_key.service["s3"]') and wired(a, "cloud_watch_logs_group_arn", "aws_cloudwatch_log_group.main"), "CLOUDTRAIL_DESTINATIONS", a)
    root_call = plan["configuration"]["root_module"]["module_calls"]["baseline"]["expressions"]
    expected = set(root_call["regions"]["constant_value"])
    require(expected == set(root_call["enabled_regions"]["constant_value"]), "REGIONAL_COVERAGE")
    for kind in ["aws_guardduty_detector", "aws_securityhub_account", "aws_config_configuration_recorder_status"]:
        require({v["region"] for _, v in selected(kind)} == expected, "REGIONAL_COVERAGE", kind)
    for a, v in selected("aws_guardduty_detector"):
        require(v["enable"], "GUARDDUTY_ENABLED", a)
    features = {(v["region"], v["name"]) for _, v in selected("aws_guardduty_detector_feature") if v["status"] == "ENABLED"}
    for a, v in selected("aws_guardduty_detector_feature"):
        require(v["status"] == "ENABLED", "GUARDDUTY_FEATURE", a)
    for region in expected:
        require((region, "S3_DATA_EVENTS") in features, "S3_PROTECTION", region)
        require((region, "EBS_MALWARE_PROTECTION") in features, "MALWARE_PROTECTION", region)
    require(bool(selected("aws_guardduty_malware_protection_plan")), "MALWARE_PROTECTION", "s3-uploads")
    for a, v in selected("aws_config_configuration_recorder_status"):
        require(v["is_enabled"], "CONFIG_ENABLED", a)
    home = root_call["region"]["constant_value"]
    for a, v in selected("aws_config_configuration_recorder"):
        require(v["recording_group"][0]["all_supported"] is True and v["recording_group"][0]["include_global_resource_types"] == (v["region"] == home), "CONFIG_GLOBAL_HOME", a)
    global_rules = {"IAM_PASSWORD_POLICY", "ROOT_ACCOUNT_MFA_ENABLED", "IAM_ROOT_ACCESS_KEY_CHECK"}
    rule_ids = {"CLOUD_TRAIL_ENABLED", "ENCRYPTED_VOLUMES", "GUARDDUTY_ENABLED_CENTRALIZED", "S3_BUCKET_PUBLIC_READ_PROHIBITED"} | global_rules
    for region in expected:
        actual = {v["source"][0]["source_identifier"] for _, v in selected("aws_config_config_rule") if v["region"] == region}
        require(actual == (rule_ids if region == home else rule_ids - global_rules), "CONFIG_RULES", region)
    for a, v in selected("aws_sns_topic"):
        require(wired(a, "kms_master_key_id", "aws_kms_key.alerts.arn"), "SNS_CMK", a)
    for a, v in selected("aws_cloudwatch_metric_alarm"):
        require(wired(a, "alarm_actions", "module.regional"), "ALARM_SNS", a)
    for a, v in selected("aws_vpc_endpoint"):
        require(v.get("policy") is not None or wired(a, "policy", "local.endpoint_policies"), "ENDPOINT_POLICY", a)
    for a, v in selected("aws_cloudwatch_event_rule"):
        event = json.loads(v["event_pattern"])
        require(event["detail"]["severity"] == [{"numeric": [">=", 7, "<=", 10]}], "HIGH_CRITICAL", a)
    for region in expected:
        subscriptions = [v["standards_arn"] for _, v in selected("aws_securityhub_standards_subscription") if v["region"] == region]
        require(any(x.endswith("cis-aws-foundations-benchmark/v/1.4.0") for x in subscriptions) and any(x.endswith("aws-foundational-security-best-practices/v/1.0.0") for x in subscriptions), "SECURITYHUB_STANDARDS", region)
    for a, v in selected("aws_wafv2_web_acl_association"):
        require(wired(a, "resource_arn", "aws_lb.public.arn") and wired(a, "web_acl_arn", "module.alb_waf.arn"), "WAF_ASSOCIATION", a)
    for a, v in selected("aws_cloudfront_distribution"):
        require(wired(a, "web_acl_id", "module.edge_waf.arn"), "WAF_ASSOCIATION", a)
        require(wired(a, None, "aws_cloudfront_function.client_ip.arn"), "TRUSTED_CLIENT_IP", a)
        require(any(h["name"] == "X-FleetSec-Origin" for o in v["origin"] for h in o["custom_header"]), "ORIGIN_ACCESS", a)
    for a, v in selected("aws_lb_listener"):
        require(v["default_action"][0]["type"] == "fixed-response" and v["default_action"][0]["fixed_response"][0]["status_code"] == "403", "ORIGIN_ACCESS", a)
    require(any("X-FleetSec-Origin" in values(v, "http_header_name") for _, v in selected("aws_lb_listener_rule")), "ORIGIN_ACCESS")
    require({v["scope"] for _, v in selected("aws_wafv2_web_acl")} == {"CLOUDFRONT", "REGIONAL"}, "WAF_SCOPES")
    require(plan["configuration"]["provider_config"]["aws.edge"]["expressions"]["region"]["constant_value"] == "us-east-1", "EDGE_REGION")
    for a, v in selected("aws_wafv2_web_acl"):
        rules = {r["name"]: r for r in v["rule"]}
        for name in ["AWSManagedRulesSQLiRuleSet", "AWSManagedRulesKnownBadInputsRuleSet"]:
            rule = rules.get(name, {})
            require(bool(values(rule, "none")) and not any(values(rule, "count")) and not any(values(rule, "rule_action_override")), "WAF_BLOCK", a + "/" + name)
        common = rules.get("AWSManagedRulesCommonRuleSet", {})
        group = (common.get("override_action") or [{}])[0]
        require(bool(group.get("none")) and not group.get("count"), "WAF_BLOCK", a + "/AWSManagedRulesCommonRuleSet")
        overrides = [o for batch in values(common, "rule_action_override") for o in batch]
        count_only = all(bool(o["action_to_use"][0].get("count")) and not any(o["action_to_use"][0].get(k) for k in ("allow", "block", "captcha", "challenge")) for o in overrides)
        require(sorted(o["name"] for o in overrides) == sorted(WAF_COUNT_ALLOWLIST) and count_only, "WAF_COUNT_ALLOWLIST", a)
        rate = values(rules.get("AuthenticationRate", {}), "rate_based_statement")
        rate = rate[0][0] if rate else {}
        require(rate.get("limit") == 1000 and rate.get("evaluation_window_sec") == 300, "AUTH_RATE", a)
        require("^/api/token(/refresh)?/?$" in values(rate, "regex_string"), "AUTH_PATHS", a)
        require(rate.get("aggregate_key_type") == ("IP" if v["scope"] == "CLOUDFRONT" else "FORWARDED_IP"), "TRUSTED_CLIENT_IP", a)
        require(values(rules.get("Geography", {}), "country_codes") == [["CO", "PE", "US"]], "GEO_COUNTRIES", a)
        require(bool(values(rules.get("Geography", {}), "not_statement")) and bool(values(rules.get("Geography", {}), "block")), "GEO_NO_BYPASS", a)
    if policies is not None:
        for error in permission_errors(policies):
            require(False, "IAM_LEAST_PRIVILEGE", error)
    return failures

"""Local evaluator for the documented JSON-filter subset used by FleetSec.

It rejects unsupported grammar. This is not AWS TestMetricFilter; replay against
that API remains an operational acceptance check.
"""
import json
import re

TOKEN = re.compile(r'\s*(\$\.[A-Za-z0-9_.]+|"(?:[^"\\]|\\.)*"|!=|=|&&|\|\||[(){}]|NOT\b|EXISTS\b|true\b|false\b)')
MISSING = object()


def matches(pattern, event):
    tokens = []
    position = 0
    while position < len(pattern):
        if not pattern[position:].strip():
            break
        match = TOKEN.match(pattern, position)
        if not match:
            raise ValueError("Unsupported metric-filter grammar")
        tokens.append(match.group(1))
        position = match.end()
    index = 0

    def take(expected=None):
        nonlocal index
        if index >= len(tokens):
            raise ValueError("Truncated filter")
        token = tokens[index]
        index += 1
        if expected is not None and token != expected:
            raise ValueError("Unexpected token")
        return token

    def atom():
        if tokens[index] == "(":
            take("(")
            result = expression()
            take(")")
            return result
        path = take()
        if not path.startswith("$."):
            raise ValueError("Expected event path")
        actual = event
        for segment in path[2:].split("."):
            actual = actual.get(segment, MISSING) if isinstance(actual, dict) else MISSING
        operation = take()
        if operation == "NOT":
            take("EXISTS")
            return actual is MISSING
        if operation not in {"=", "!="}:
            raise ValueError("Unsupported comparison")
        expected = json.loads(take())
        if actual is MISSING:
            return False
        return actual == expected if operation == "=" else actual != expected

    def conjunction():
        result = atom()
        while index < len(tokens) and tokens[index] == "&&":
            take("&&")
            other = atom()
            result = result and other
        return result

    def expression():
        result = conjunction()
        while index < len(tokens) and tokens[index] == "||":
            take("||")
            other = conjunction()
            result = result or other
        return result

    take("{")
    result = expression()
    take("}")
    if index != len(tokens):
        raise ValueError("Trailing filter tokens")
    return result


CASES = {
    "root": ([{"userIdentity": {"type": "Root"}, "eventName": "ConsoleLogin"}],
             [{"userIdentity": {"type": "IAMUser"}, "eventName": "ConsoleLogin"}, {"userIdentity": {"type": "Root"}, "eventName": "ListBuckets"}, {}]),
    "root_use": ([{"userIdentity": {"type": "Root"}, "eventType": "AwsApiCall", "eventName": "ListBuckets"}],
                 [{"userIdentity": {"type": "Root", "invokedBy": "service"}, "eventType": "AwsApiCall"}, {"userIdentity": {"type": "Root"}, "eventType": "AwsServiceEvent"}, {}]),
    "iam": ([{"eventSource": "iam.amazonaws.com", "readOnly": False, "eventName": name} for name in ["CreateRole", "AttachRolePolicy", "DeleteUser", "UpdateAssumeRolePolicy"]],
            [{"eventSource": "iam.amazonaws.com", "readOnly": True, "eventName": "ListRoles"}, {"eventSource": "s3.amazonaws.com", "readOnly": False}, {}]),
    "security_group": ([{"eventSource": "ec2.amazonaws.com", "eventName": name} for name in ["AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress", "CreateSecurityGroup", "DeleteSecurityGroup", "ModifySecurityGroupRules"]],
                       [{"eventSource": "ec2.amazonaws.com", "eventName": "DescribeSecurityGroups"}, {"eventSource": "other", "eventName": "CreateSecurityGroup"}, {}]),
    "kms_rotation": ([{"eventSource": "kms.amazonaws.com", "eventName": "DisableKeyRotation"}],
                     [{"eventSource": "kms.amazonaws.com", "eventName": "EnableKeyRotation"}, {"eventSource": "other", "eventName": "DisableKeyRotation"}, {}]),
    "kms_deletion": ([{"eventSource": "kms.amazonaws.com", "eventName": name} for name in ["DisableKey", "ScheduleKeyDeletion"]],
                     [{"eventSource": "kms.amazonaws.com", "eventName": "EnableKey"}, {"eventSource": "kms.amazonaws.com", "eventName": "CancelKeyDeletion"}, {"eventSource": "other", "eventName": "DisableKey"}, {}]),
}


def filter_failures(plan):
    resources = plan["resource_changes"]
    filters = {r["address"].split('["')[-1].removesuffix('"]'): r["change"]["after"]["pattern"]
               for r in resources if r["type"] == "aws_cloudwatch_log_metric_filter"}
    failures = []
    for name, (positive, negative) in CASES.items():
        try:
            ok = name in filters and all(matches(filters[name], e) for e in positive) and not any(matches(filters[name], e) for e in negative)
        except (ValueError, IndexError):
            ok = False
        if not ok:
            failures.append({"control": "METRIC_PATTERN", "resource": name})
    alarms = [r for r in resources if r["type"] == "aws_cloudwatch_metric_alarm"]
    if len(alarms) != len(CASES):
        failures.append({"control": "ALARM_COVERAGE", "resource": "alarms"})
    for r in alarms:
        v = r["change"]["after"]
        if v["threshold"] != 1 or v["evaluation_periods"] != 1 or v["comparison_operator"] != "GreaterThanOrEqualToThreshold":
            failures.append({"control": "ALARM_THRESHOLD", "resource": r["address"]})
    return failures

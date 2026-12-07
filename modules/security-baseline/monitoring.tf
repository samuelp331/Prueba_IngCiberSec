locals {
  metric_patterns = {
    root           = "{ ($.userIdentity.type = \"Root\") && ($.eventName = \"ConsoleLogin\") }"
    root_use       = "{ ($.userIdentity.type = \"Root\") && ($.userIdentity.invokedBy NOT EXISTS) && ($.eventType != \"AwsServiceEvent\") }"
    iam            = "{ ($.eventSource = \"iam.amazonaws.com\") && ($.readOnly = false) }"
    security_group = "{ ($.eventSource = \"ec2.amazonaws.com\") && (($.eventName = \"AuthorizeSecurityGroupIngress\") || ($.eventName = \"AuthorizeSecurityGroupEgress\") || ($.eventName = \"RevokeSecurityGroupIngress\") || ($.eventName = \"RevokeSecurityGroupEgress\") || ($.eventName = \"CreateSecurityGroup\") || ($.eventName = \"DeleteSecurityGroup\") || ($.eventName = \"ModifySecurityGroupRules\")) }"
    kms_rotation   = "{ ($.eventSource = \"kms.amazonaws.com\") && ($.eventName = \"DisableKeyRotation\") }"
    kms_deletion   = "{ ($.eventSource = \"kms.amazonaws.com\") && (($.eventName = \"DisableKey\") || ($.eventName = \"ScheduleKeyDeletion\")) }"
  }
}
resource "aws_cloudwatch_log_metric_filter" "security" {
  for_each       = local.metric_patterns
  name           = "${var.name}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.main["trail"].name
  pattern        = each.value
  metric_transformation {
    name          = each.key
    namespace     = "FleetSec/Security"
    value         = "1"
    default_value = "0"
  }
}
resource "aws_cloudwatch_metric_alarm" "security" {
  for_each            = local.metric_patterns
  alarm_name          = "${var.name}-${each.key}"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = aws_cloudwatch_log_metric_filter.security[each.key].metric_transformation[0].name
  namespace           = "FleetSec/Security"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = [module.regional[var.region].sns_arn]
}

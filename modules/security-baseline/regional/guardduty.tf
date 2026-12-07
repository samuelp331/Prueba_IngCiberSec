resource "aws_guardduty_detector" "main" {
  #checkov:skip=CKV2_AWS_3:Standalone account scope has no AWS Organizations administrator/member relationship. See infra/checks/exceptions.json.
  region                       = var.region
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}
resource "aws_guardduty_detector_feature" "s3" {
  region      = var.region
  detector_id = aws_guardduty_detector.main.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}
# Malware Protection for EC2 (EBS) is enabled in every region as an account guardrail;
# Malware Protection for S3 covers the uploads bucket in guardduty.tf.
resource "aws_guardduty_detector_feature" "malware" {
  region      = var.region
  detector_id = aws_guardduty_detector.main.id
  name        = "EBS_MALWARE_PROTECTION"
  status      = "ENABLED"
}
resource "aws_cloudwatch_event_rule" "guardduty" {
  region        = var.region
  name          = "${var.name}-guardduty-high-critical"
  event_pattern = jsonencode({ source = ["aws.guardduty"], "detail-type" = ["GuardDuty Finding"], detail = { severity = [{ numeric = [">=", 7, "<=", 10] }] } })
}
resource "aws_cloudwatch_event_target" "guardduty" {
  role_arn   = aws_iam_role.event_delivery.arn
  region     = var.region
  rule       = aws_cloudwatch_event_rule.guardduty.name
  arn        = aws_sns_topic.alerts.arn
  depends_on = [aws_iam_role_policy.event_delivery]
}
resource "aws_iam_role" "event_delivery" {
  name = "${var.name}-${var.region}-events"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect    = "Allow", Principal = { Service = "events.amazonaws.com" }, Action = "sts:AssumeRole",
    Condition = { StringEquals = { "aws:SourceAccount" = var.account_id }, ArnEquals = { "aws:SourceArn" = "arn:aws:events:${var.region}:${var.account_id}:rule/${var.name}-guardduty-high-critical" } }
  }] })
}
resource "aws_iam_role_policy" "event_delivery" {
  role = aws_iam_role.event_delivery.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = ["sns:Publish"], Resource = aws_sns_topic.alerts.arn },
    { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.alerts.arn, Condition = { StringEquals = { "kms:ViaService" = "sns.${var.region}.amazonaws.com" } } }
  ] })
}

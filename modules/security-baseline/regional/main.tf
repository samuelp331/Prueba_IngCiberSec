terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.22.1" }
  }
}
variable "region" { type = string }
variable "home_region" { type = string }
variable "account_id" { type = string }
variable "name" { type = string }
variable "admins" { type = list(string) }
variable "config_role" { type = string }
variable "config_bucket" { type = string }
variable "config_key" { type = string }
variable "alert_email" { type = string }
resource "aws_kms_key" "alerts" {
  region                  = var.region
  description             = "Regional security notification encryption"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Sid = "KeyAdministration", Effect = "Allow", Principal = { AWS = var.admins }, Resource = "*", Action = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy", "kms:EnableKey", "kms:DisableKey", "kms:EnableKeyRotation", "kms:DisableKeyRotation", "kms:GetKeyRotationStatus", "kms:UpdateKeyDescription", "kms:TagResource", "kms:UntagResource", "kms:ListResourceTags", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"] },
    { Sid = "NotificationEncryption", Effect = "Allow", Principal = { Service = ["cloudwatch.amazonaws.com", "cloudtrail.amazonaws.com"] }, Resource = "*", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } } },
    { Sid = "EventDeliveryRole", Effect = "Allow", Principal = { AWS = "arn:aws:iam::${var.account_id}:role/${var.name}-${var.region}-events" }, Resource = "*", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Condition = { StringEquals = { "kms:ViaService" = "sns.${var.region}.amazonaws.com" } } }
  ] })
  depends_on = [aws_iam_role.event_delivery]
}
resource "aws_sns_topic" "alerts" {
  #checkov:skip=CKV_AWS_26:Checkov plan treats a new CMK ARN as absent before apply. See infra/checks/exceptions.json.
  region            = var.region
  name              = "${var.name}-security"
  kms_master_key_id = aws_kms_key.alerts.arn
}
resource "aws_sns_topic_subscription" "email" {
  region    = var.region
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}
resource "aws_sns_topic_policy" "alerts" {
  region = var.region
  arn    = aws_sns_topic.alerts.arn
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "sns:Publish", Resource = aws_sns_topic.alerts.arn, Condition = { ArnEquals = { "aws:SourceArn" = "arn:aws:cloudtrail:${var.home_region}:${var.account_id}:trail/${var.name}" } } },
    { Effect = "Allow", Principal = { AWS = aws_iam_role.event_delivery.arn }, Action = "sns:Publish", Resource = aws_sns_topic.alerts.arn },
    { Effect = "Allow", Principal = { Service = "cloudwatch.amazonaws.com" }, Action = "sns:Publish", Resource = aws_sns_topic.alerts.arn, Condition = { StringEquals = { "aws:SourceAccount" = var.account_id }, ArnLike = { "aws:SourceArn" = "arn:aws:cloudwatch:${var.region}:${var.account_id}:alarm:${var.name}-*" } } },
    { Effect = "Deny", Principal = "*", Action = "sns:Publish", Resource = aws_sns_topic.alerts.arn, Condition = { Bool = { "aws:SecureTransport" = "false" } } }
  ] })
}
output "sns_arn" { value = aws_sns_topic.alerts.arn }

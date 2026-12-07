locals {
  key_admin_actions = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy", "kms:EnableKey", "kms:DisableKey", "kms:EnableKeyRotation", "kms:DisableKeyRotation", "kms:GetKeyRotationStatus", "kms:UpdateKeyDescription", "kms:TagResource", "kms:UntagResource", "kms:ListResourceTags", "kms:ListGrants", "kms:RevokeGrant", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias"]
}
resource "aws_kms_key" "service" {
  for_each                = toset(["rds", "s3", "ecs"])
  description             = "${var.name} ${each.key} independent CMK"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy = jsonencode({ Version = "2012-10-17", Statement = concat([
    { Sid = "ExplicitKeyAdministrators", Effect = "Allow", Principal = { AWS = var.kms_admin_arns }, Action = local.key_admin_actions, Resource = "*" },
    { Sid = "DeploymentUse", Effect = "Allow", Principal = { AWS = var.kms_admin_arns }, Action = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"], Resource = "*" },
    { Sid = "AWSResourceGrants", Effect = "Allow", Principal = { AWS = var.kms_admin_arns }, Action = ["kms:CreateGrant"], Resource = "*", Condition = { Bool = { "kms:GrantIsForAWSResource" = "true" } } }
    ], [for statement in [
      { Sid = "CloudTrailEncryption", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = ["kms:GenerateDataKey", "kms:DescribeKey"], Resource = "*", Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn }, StringLike = { "kms:EncryptionContext:aws:cloudtrail:arn" = local.trail_arn } } },
      { Sid = "LogDeliveryEncryption", Effect = "Allow", Principal = { Service = "delivery.logs.amazonaws.com" }, Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = "*", Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } } },
      { Sid = "ConfigEncryption", Effect = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = "*", Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } } },
      { Sid = "MalwareRead", Effect = "Allow", Principal = { AWS = local.role_arns.malware }, Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = "*", Condition = { StringEquals = { "kms:ViaService" = "s3.${var.region}.amazonaws.com" } } }
      ] : statement if each.key == "s3"], [for statement in [
      { Sid = "SecretConsumers", Effect = "Allow", Principal = { AWS = [local.role_arns.execution, local.role_arns.rotation] }, Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = "*", Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.${var.region}.amazonaws.com" } } },
      { Sid = "CloudWatchEncryption", Effect = "Allow", Principal = { Service = "logs.${var.region}.amazonaws.com" }, Action = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncryptFrom", "kms:ReEncryptTo", "kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"], Resource = "*", Condition = { ArnLike = { "kms:EncryptionContext:aws:logs:arn" = ["${local.log_arn}/*", "arn:aws:logs:${var.region}:${var.account_id}:log-group:RDSOSMetrics"] } } },
      { Sid = "FargateStorage", Effect = "Allow", Principal = { Service = "fargate.amazonaws.com" }, Action = ["kms:GenerateDataKeyWithoutPlaintext"], Resource = "*", Condition = { StringEquals = { "kms:EncryptionContext:aws:ecs:clusterAccount" = var.account_id, "kms:EncryptionContext:aws:ecs:clusterName" = var.name } } },
      { Sid = "FargateGrant", Effect = "Allow", Principal = { Service = "fargate.amazonaws.com" }, Action = ["kms:CreateGrant"], Resource = "*", Condition = { "ForAllValues:StringEquals" = { "kms:GrantOperations" = ["Decrypt"] }, StringEquals = { "kms:EncryptionContext:aws:ecs:clusterAccount" = var.account_id, "kms:EncryptionContext:aws:ecs:clusterName" = var.name } } }
      ] : statement if each.key == "ecs"], [for statement in [
      { Sid = "RotationMasterRead", Effect = "Allow", Principal = { AWS = local.role_arns.rotation }, Action = ["kms:Decrypt"], Resource = "*", Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.${var.region}.amazonaws.com" } } }
  ] : statement if each.key == "rds"]) })
  depends_on = [aws_iam_role.service]
  tags       = local.tags
}
resource "aws_kms_alias" "service" {
  for_each      = aws_kms_key.service
  name          = "alias/${var.name}-${each.key}"
  target_key_id = each.value.key_id
}

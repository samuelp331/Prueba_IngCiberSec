resource "aws_iam_role_policy" "malware" {
  role = aws_iam_role.service["malware"].id
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = ["events:PutRule", "events:DeleteRule", "events:PutTargets", "events:RemoveTargets"], Resource = "arn:aws:events:${var.region}:${var.account_id}:rule/DO-NOT-DELETE-AmazonGuardDutyMalwareProtectionS3*", Condition = { StringEquals = { "events:ManagedBy" = "malware-protection-plan.guardduty.amazonaws.com" } } },
    { Effect = "Allow", Action = ["events:DescribeRule", "events:ListTargetsByRule"], Resource = "arn:aws:events:${var.region}:${var.account_id}:rule/DO-NOT-DELETE-AmazonGuardDutyMalwareProtectionS3*" },
    { Effect = "Allow", Action = ["s3:PutBucketNotification", "s3:GetBucketNotification", "s3:ListBucket"], Resource = aws_s3_bucket.main["uploads"].arn },
    { Effect = "Allow", Action = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObjectTagging", "s3:GetObjectTagging", "s3:PutObjectVersionTagging", "s3:GetObjectVersionTagging"], Resource = "${aws_s3_bucket.main["uploads"].arn}/*" },
    { Effect = "Allow", Action = ["s3:PutObject"], Resource = "${aws_s3_bucket.main["uploads"].arn}/malware-protection-resource-validation-object" },
    { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.service["s3"].arn, Condition = { StringEquals = { "kms:ViaService" = "s3.${var.region}.amazonaws.com" } } }
  ] })
}
resource "aws_guardduty_malware_protection_plan" "uploads" {
  role = aws_iam_role.service["malware"].arn
  protected_resource {
    s3_bucket { bucket_name = aws_s3_bucket.main["uploads"].id }
  }
  actions {
    tagging { status = "ENABLED" }
  }
  depends_on = [aws_iam_role_policy.malware, module.regional]
  tags       = local.tags
}

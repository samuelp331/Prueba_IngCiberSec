resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_notification" "events" {
  for_each    = aws_s3_bucket.main
  bucket      = each.value.bucket
  eventbridge = true
}
resource "aws_s3_bucket" "main" {
  #checkov:skip=CKV2_AWS_62:Plan graph cannot link for_each bucket notification resources. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_18:Access is the terminal S3 logging sink; logging it into itself or another cyclic sink is prohibited. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_21:Checkov plan loses for_each associations to standalone bucket controls. See infra/checks/exceptions.json.
  #checkov:skip=CKV2_AWS_6:Checkov plan loses for_each associations to standalone bucket controls. See infra/checks/exceptions.json.
  #checkov:skip=CKV2_AWS_61:Checkov plan loses for_each associations to standalone bucket controls. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_19:SSE-KMS on audit telemetry uploads cdn; ALB and S3 access-log sinks require SSE-S3. Checkov cannot resolve the per-instance encryption graph. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_145:SSE-KMS on audit telemetry uploads cdn; ALB and S3 access-log sinks require SSE-S3. Checkov cannot resolve the per-instance encryption graph. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_144:Cross-region S3 replication is outside the declared storage architecture; regional detection is not replication. See infra/checks/exceptions.json.
  for_each            = local.bucket_names
  bucket              = each.value
  object_lock_enabled = each.key == "audit"
  force_destroy       = false
  tags                = local.tags
}
resource "aws_s3_bucket_public_access_block" "main" {
  for_each                = aws_s3_bucket.main
  bucket                  = each.value.bucket
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_ownership_controls" "main" {
  #checkov:skip=CKV2_AWS_65:Only cdn permits ACLs because CloudFront legacy log delivery requires them. Other buckets enforce ownership. See infra/checks/exceptions.json.
  for_each = aws_s3_bucket.main
  bucket   = each.value.bucket
  rule { object_ownership = each.key == "cdn" ? "BucketOwnerPreferred" : "BucketOwnerEnforced" }
}
resource "aws_s3_bucket_versioning" "main" {
  for_each = aws_s3_bucket.main
  bucket   = each.value.bucket
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "main" {
  for_each = aws_s3_bucket.main
  bucket   = each.value.bucket
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = contains(["access", "alb"], each.key) ? "AES256" : "aws:kms"
      kms_master_key_id = contains(["access", "alb"], each.key) ? null : aws_kms_key.service["s3"].arn
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "main" {
  for_each = aws_s3_bucket.main
  bucket   = each.value.bucket
  rule {
    id     = "archive"
    status = "Enabled"
    filter { prefix = "" }
    transition {
      days          = 180
      storage_class = "GLACIER"
    }
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
    noncurrent_version_transition {
      noncurrent_days = 180
      storage_class   = "GLACIER"
    }
  }
  depends_on = [aws_s3_bucket_versioning.main]
}
resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.main["audit"].id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 365
    }
  }
  depends_on = [aws_s3_bucket_versioning.main]
}
resource "aws_s3_bucket_logging" "main" {
  for_each      = { for k, b in aws_s3_bucket.main : k => b if k != "access" }
  bucket        = each.value.bucket
  target_bucket = aws_s3_bucket.main["access"].id
  target_prefix = "${each.key}/"
  depends_on    = [aws_s3_bucket_policy.main]
}
resource "aws_s3_bucket_policy" "main" {
  for_each = aws_s3_bucket.main
  bucket   = each.value.bucket
  policy = jsonencode({ Version = "2012-10-17", Statement = concat([
    { Sid = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = "s3:*", Resource = [local.bucket_arns[each.key], "${local.bucket_arns[each.key]}/*"], Condition = { Bool = { "aws:SecureTransport" = "false" } } }
    ], [for statement in [
      { Sid = "TrailAcl", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "s3:GetBucketAcl", Resource = local.bucket_arns[each.key], Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } } },
      { Sid = "TrailDelivery", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "s3:PutObject", Resource = "${local.bucket_arns[each.key]}/AWSLogs/${var.account_id}/*", Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn, "s3:x-amz-acl" = "bucket-owner-full-control" } } }
      ] : statement if each.key == "audit"], [for statement in [
      { Sid = "TelemetryAcl", Effect = "Allow", Principal = { Service = ["delivery.logs.amazonaws.com", "config.amazonaws.com"] }, Action = ["s3:GetBucketAcl", "s3:ListBucket"], Resource = local.bucket_arns[each.key], Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } } },
      { Sid = "TelemetryDelivery", Effect = "Allow", Principal = { Service = ["delivery.logs.amazonaws.com", "config.amazonaws.com"] }, Action = "s3:PutObject", Resource = ["${local.bucket_arns[each.key]}/flow/AWSLogs/${var.account_id}/*", "${local.bucket_arns[each.key]}/AWSLogs/${var.account_id}/Config/*"], Condition = { StringEquals = { "aws:SourceAccount" = var.account_id, "s3:x-amz-acl" = "bucket-owner-full-control" } } }
      ] : statement if each.key == "telemetry"], [for statement in [
      { Sid = "S3AccessDelivery", Effect = "Allow", Principal = { Service = "logging.s3.amazonaws.com" }, Action = "s3:PutObject", Resource = "${local.bucket_arns[each.key]}/*", Condition = { StringEquals = { "aws:SourceAccount" = var.account_id }, ArnEquals = { "aws:SourceArn" = [for k, arn in local.bucket_arns : arn if k != "access"] } } }
      ] : statement if each.key == "access"], [for statement in [
      { Sid = "AlbDelivery", Effect = "Allow", Principal = { Service = "logdelivery.elasticloadbalancing.amazonaws.com" }, Action = "s3:PutObject", Resource = "${local.bucket_arns[each.key]}/AWSLogs/${var.account_id}/*" }
  ] : statement if each.key == "alb"]) })
}

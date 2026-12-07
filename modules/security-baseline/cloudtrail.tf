resource "aws_cloudwatch_log_group" "main" {
  for_each          = toset(["flow", "trail", "ecs", "rotation"])
  name              = "/fleetsec/${var.name}/${each.key}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service["ecs"].arn
  tags              = local.tags
}
resource "aws_cloudtrail" "main" {
  sns_topic_name                = module.regional[var.region].sns_arn
  name                          = var.name
  s3_bucket_name                = aws_s3_bucket.main["audit"].id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  enable_logging                = true
  kms_key_id                    = aws_kms_key.service["s3"].arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.main["trail"].arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.service["trail"].arn
  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.main["uploads"].arn}/"]
    }
  }
  depends_on = [aws_s3_bucket_policy.main, aws_s3_bucket_object_lock_configuration.audit, aws_iam_role_policy.logs]
  tags       = local.tags
}

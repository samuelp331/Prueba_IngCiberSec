# AWS Config service-linked role is global; AWS manages its inventory read permissions.
resource "aws_iam_service_linked_role" "config" { aws_service_name = "config.amazonaws.com" }
module "regional" {
  for_each      = var.regions
  source        = "./regional"
  region        = each.key
  home_region   = var.region
  account_id    = var.account_id
  name          = var.name
  admins        = var.kms_admin_arns
  config_role   = aws_iam_service_linked_role.config.arn
  config_bucket = aws_s3_bucket.main["telemetry"].id
  config_key    = aws_kms_key.service["s3"].arn
  alert_email   = var.alert_email
  depends_on    = [aws_s3_bucket_policy.main]
}

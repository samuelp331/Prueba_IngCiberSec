resource "aws_config_configuration_recorder" "main" {
  #checkov:skip=CKV2_AWS_48:Global IAM recording is enabled only in the home region, not duplicated regionally. See infra/checks/exceptions.json.
  region   = var.region
  name     = var.name
  role_arn = var.config_role
  recording_group {
    all_supported                 = true
    include_global_resource_types = var.region == var.home_region
  }
}
resource "aws_config_delivery_channel" "main" {
  region         = var.region
  name           = var.name
  s3_bucket_name = var.config_bucket
  s3_kms_key_arn = var.config_key
  depends_on     = [aws_config_configuration_recorder.main]
}
resource "aws_config_configuration_recorder_status" "main" {
  #checkov:skip=CKV2_AWS_45:Plan graph cannot link the new regional recorder ID to its enabled status. See infra/checks/exceptions.json.
  region     = var.region
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}
locals {
  config_rules = {
    cloudtrail-enabled               = { identifier = "CLOUD_TRAIL_ENABLED", parameters = {} }
    encrypted-volumes                = { identifier = "ENCRYPTED_VOLUMES", parameters = {} }
    guardduty-enabled-centralized    = { identifier = "GUARDDUTY_ENABLED_CENTRALIZED", parameters = {} }
    s3-bucket-public-read-prohibited = { identifier = "S3_BUCKET_PUBLIC_READ_PROHIBITED", parameters = {} }
    iam-password-policy              = { identifier = "IAM_PASSWORD_POLICY", parameters = { MinimumPasswordLength = "14", MaxPasswordAge = "90", PasswordReusePrevention = "24", RequireUppercaseCharacters = "true", RequireLowercaseCharacters = "true", RequireSymbols = "true", RequireNumbers = "true" } }
    root-account-mfa-enabled         = { identifier = "ROOT_ACCOUNT_MFA_ENABLED", parameters = {} }
    iam-root-access-key-check        = { identifier = "IAM_ROOT_ACCESS_KEY_CHECK", parameters = {} }
  }
}
resource "aws_config_config_rule" "baseline" {
  for_each         = { for name, rule in local.config_rules : name => rule if var.region == var.home_region || !contains(["iam-password-policy", "root-account-mfa-enabled", "iam-root-access-key-check"], name) }
  region           = var.region
  name             = each.key
  input_parameters = jsonencode(each.value.parameters)
  source {
    owner             = "AWS"
    source_identifier = each.value.identifier
  }
  depends_on = [aws_config_configuration_recorder_status.main]
}

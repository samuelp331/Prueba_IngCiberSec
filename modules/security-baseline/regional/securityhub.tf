resource "aws_securityhub_account" "main" {
  region                    = var.region
  enable_default_standards  = false
  control_finding_generator = "SECURITY_CONTROL"
  auto_enable_controls      = true
  depends_on                = [aws_config_configuration_recorder_status.main]
}
resource "aws_securityhub_standards_subscription" "baseline" {
  for_each      = toset(["aws-foundational-security-best-practices/v/1.0.0", "cis-aws-foundations-benchmark/v/1.4.0"])
  region        = var.region
  standards_arn = "arn:aws:securityhub:${var.region}::standards/${each.key}"
  depends_on    = [aws_securityhub_account.main]
}

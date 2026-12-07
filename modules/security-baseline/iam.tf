resource "aws_iam_account_password_policy" "baseline" {
  minimum_password_length        = 14
  max_password_age               = 90
  password_reuse_prevention      = 24
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
}
resource "aws_iam_role" "service" {
  for_each = {
    execution = "ecs-tasks.amazonaws.com", task = "ecs-tasks.amazonaws.com",
    rotation  = "lambda.amazonaws.com", flow = "vpc-flow-logs.amazonaws.com",
    trail     = "cloudtrail.amazonaws.com", malware = "malware-protection-plan.guardduty.amazonaws.com"
  }
  name = "${var.name}-${each.key}"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Principal = { Service = each.value }, Action = "sts:AssumeRole"
    Condition = contains(["execution", "task", "flow", "trail", "malware"], each.key) ? {
      StringEquals = { "aws:SourceAccount" = var.account_id }
    } : {}
  }] })
  tags = local.tags
}
resource "aws_iam_role_policy" "execution" {
  role = aws_iam_role.service["execution"].id
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Sid = "EcrAuthorizationOnly", Effect = "Allow", Action = ["ecr:GetAuthorizationToken"], Resource = "*" },
    { Effect = "Allow", Action = ["ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"], Resource = var.repository_arn },
    { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${local.log_arn}/ecs:log-stream:*" },
    { Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = [aws_secretsmanager_secret.app.arn, aws_secretsmanager_secret.django.arn] },
    { Effect = "Allow", Action = ["kms:Decrypt"], Resource = aws_kms_key.service["ecs"].arn,
    Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.${var.region}.amazonaws.com" } } }
  ] })
}
# The task role intentionally has no identity permissions. Secrets injection is execution-role work.
resource "aws_iam_role_policy" "logs" {
  for_each = toset(["flow", "trail"])
  role     = aws_iam_role.service[each.key].id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect   = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"],
    Resource = "${local.log_arn}/${each.key}:log-stream:*"
  }] })
}

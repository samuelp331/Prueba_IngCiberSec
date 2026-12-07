locals {
  endpoint_policies = {
    "ecr.api" = jsonencode({ Version = "2012-10-17", Statement = [
      { Effect = "Allow", Principal = { AWS = local.role_arns.execution }, Action = ["ecr:GetAuthorizationToken"], Resource = "*" },
      { Effect = "Allow", Principal = { AWS = local.role_arns.execution }, Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"], Resource = var.repository_arn }
    ] })
    "ecr.dkr" = jsonencode({ Version = "2012-10-17", Statement = [
      { Effect = "Allow", Principal = { AWS = local.role_arns.execution }, Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"], Resource = var.repository_arn }
    ] })
    logs = jsonencode({ Version = "2012-10-17", Statement = [
      { Effect = "Allow", Principal = { AWS = [local.role_arns.execution, local.role_arns.rotation] }, Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = ["${local.log_arn}/ecs:log-stream:*", "${local.log_arn}/rotation:log-stream:*"] }
    ] })
    secretsmanager = jsonencode({ Version = "2012-10-17", Statement = [
      { Effect = "Allow", Principal = { AWS = local.role_arns.execution }, Action = ["secretsmanager:GetSecretValue"], Resource = [aws_secretsmanager_secret.app.arn, aws_secretsmanager_secret.django.arn] },
      { Effect = "Allow", Principal = { AWS = local.role_arns.rotation }, Action = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret", "secretsmanager:PutSecretValue", "secretsmanager:UpdateSecretVersionStage"], Resource = aws_secretsmanager_secret.app.arn },
      { Effect = "Allow", Principal = { AWS = local.role_arns.rotation }, Action = ["secretsmanager:GetSecretValue"], Resource = aws_db_instance.main.master_user_secret[0].secret_arn }
    ] })
    ecs = jsonencode({ Version = "2012-10-17", Statement = [
      { Effect = "Allow", Principal = { AWS = local.role_arns.rotation }, Action = ["ecs:UpdateService"], Resource = local.service_arn }
    ] })
  }
}

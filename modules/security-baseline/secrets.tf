resource "aws_secretsmanager_secret" "app" {
  name                    = "${var.name}/database/app"
  description             = "Limited runtime database user; initialized out of Terraform by the rotation bootstrap"
  kms_key_id              = aws_kms_key.service["ecs"].arn
  recovery_window_in_days = 30
  tags                    = local.tags
}
resource "aws_secretsmanager_secret" "django" {
  #checkov:skip=CKV2_AWS_57:Django signing-key rollover requires coordinated SECRET_KEY_FALLBACKS and JWT session policy, not database rotation. See infra/checks/exceptions.json.
  name                    = "${var.name}/django/signing"
  description             = "Django signing key provisioned securely outside Terraform before starting ECS"
  kms_key_id              = aws_kms_key.service["ecs"].arn
  recovery_window_in_days = 30
  tags                    = local.tags
}
resource "aws_lambda_function" "rotation" {
  #checkov:skip=CKV_AWS_272:No AWS Signer account for the offline artifact; package SHA256 is recorded. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_50:Database rotation does not export credential-bearing execution traces to X-Ray. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_116:Secrets Manager invokes the four steps synchronously; asynchronous DLQ is not used for these failures. See infra/checks/exceptions.json.
  function_name                  = "${var.name}-rotation"
  description                    = "Four-step PostgreSQL application credential rotation and ECS rollout"
  role                           = aws_iam_role.service["rotation"].arn
  runtime                        = "python3.12"
  handler                        = "rotation.handler"
  filename                       = var.rotation_zip
  source_code_hash               = filebase64sha256(var.rotation_zip)
  timeout                        = 120
  reserved_concurrent_executions = 2
  kms_key_arn                    = aws_kms_key.service["ecs"].arn
  vpc_config {
    subnet_ids         = [for k, s in aws_subnet.layer : s.id if local.subnets[k].layer == "app"]
    security_group_ids = [aws_security_group.service["rotation"].id]
  }
  environment {
    variables = {
      APP_SECRET_ARN    = aws_secretsmanager_secret.app.arn
      MASTER_SECRET_ARN = aws_db_instance.main.master_user_secret[0].secret_arn
      DB_HOST           = aws_db_instance.main.address
      DB_NAME           = "fleetsec"
      ECS_CLUSTER       = var.name
      ECS_SERVICE       = "${var.name}-api"
    }
  }
  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.main["rotation"].name
  }
  tags = local.tags
}
resource "aws_iam_role_policy" "rotation" {
  role = aws_iam_role.service["rotation"].id
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue", "secretsmanager:UpdateSecretVersionStage"], Resource = aws_secretsmanager_secret.app.arn },
    { Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = aws_db_instance.main.master_user_secret[0].secret_arn },
    { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = [aws_kms_key.service["ecs"].arn, aws_kms_key.service["rds"].arn], Condition = { StringEquals = { "kms:ViaService" = "secretsmanager.${var.region}.amazonaws.com" } } },
    { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${local.log_arn}/rotation:log-stream:*" },
    { Effect = "Allow", Action = ["ecs:UpdateService"], Resource = local.service_arn },
    { Sid = "LambdaVpcNetwork", Effect = "Allow", Action = ["ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"], Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = var.region } } },
    { Sid = "DenyFunctionCodeEniAccess", Effect = "Deny", Action = ["ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"], Resource = "*", Condition = { ArnEquals = { "lambda:SourceFunctionArn" = "arn:aws:lambda:${var.region}:${var.account_id}:function:${var.name}-rotation" } } }
  ] })
}
resource "aws_lambda_permission" "rotation" {
  function_name  = aws_lambda_function.rotation.function_name
  action         = "lambda:InvokeFunction"
  principal      = "secretsmanager.amazonaws.com"
  source_account = var.account_id
  source_arn     = aws_secretsmanager_secret.app.arn
}
resource "aws_secretsmanager_secret_rotation" "app" {
  secret_id           = aws_secretsmanager_secret.app.id
  rotation_lambda_arn = aws_lambda_function.rotation.arn
  rotation_rules { automatically_after_days = 30 }
  depends_on = [aws_lambda_permission.rotation, aws_iam_role_policy.rotation]
}

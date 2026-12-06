resource "aws_db_subnet_group" "data" {
  name       = "${var.name}-data"
  subnet_ids = [for k, s in aws_subnet.layer : s.id if local.subnets[k].layer == "data"]
  tags       = local.tags
}
resource "aws_db_parameter_group" "postgres" {
  name   = "${var.name}-postgres16"
  family = "postgres16"
  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }
  parameter {
    name         = "log_connections"
    value        = "1"
    apply_method = "pending-reboot"
  }
}
resource "aws_db_instance" "main" {
  monitoring_interval                   = 60
  monitoring_role_arn                   = aws_iam_role.rds_monitoring.arn
  identifier                            = var.name
  engine                                = "postgres"
  engine_version                        = "16.10"
  instance_class                        = "db.t4g.small"
  allocated_storage                     = 20
  max_allocated_storage                 = 100
  storage_type                          = "gp3"
  storage_encrypted                     = true
  kms_key_id                            = aws_kms_key.service["rds"].arn
  multi_az                              = true
  publicly_accessible                   = false
  db_name                               = "fleetsec"
  username                              = "fleetsec_admin"
  manage_master_user_password           = true
  master_user_secret_kms_key_id         = aws_kms_key.service["rds"].arn
  db_subnet_group_name                  = aws_db_subnet_group.data.name
  vpc_security_group_ids                = [aws_security_group.service["data"].id]
  parameter_group_name                  = aws_db_parameter_group.postgres.name
  backup_retention_period               = 7
  copy_tags_to_snapshot                 = true
  deletion_protection                   = true
  skip_final_snapshot                   = false
  final_snapshot_identifier             = "${var.name}-final"
  auto_minor_version_upgrade            = true
  enabled_cloudwatch_logs_exports       = ["postgresql", "upgrade"]
  performance_insights_enabled          = true
  performance_insights_kms_key_id       = aws_kms_key.service["rds"].arn
  performance_insights_retention_period = 7
  iam_database_authentication_enabled   = true
  tags                                  = local.tags
}
resource "aws_cloudwatch_log_group" "rds_os" {
  name              = "RDSOSMetrics"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service["ecs"].arn
}
resource "aws_iam_role" "rds_monitoring" {
  name = "${var.name}-rds-monitoring"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect    = "Allow", Action = "sts:AssumeRole", Principal = { Service = "monitoring.rds.amazonaws.com" },
    Condition = { StringEquals = { "aws:SourceAccount" = var.account_id }, ArnLike = { "aws:SourceArn" = "arn:aws:rds:${var.region}:${var.account_id}:db:${var.name}" } }
  }] })
}
resource "aws_iam_role_policy" "rds_monitoring" {
  role = aws_iam_role.rds_monitoring.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"], Resource = "arn:aws:logs:${var.region}:${var.account_id}:log-group:RDSOSMetrics:*" }
  ] })
}
resource "aws_secretsmanager_secret_rotation" "master" {
  secret_id = aws_db_instance.main.master_user_secret[0].secret_arn
  rotation_rules { automatically_after_days = 30 }
}

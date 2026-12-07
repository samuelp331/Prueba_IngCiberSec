resource "aws_ecs_cluster" "main" {
  name = var.name
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
  configuration {
    managed_storage_configuration { fargate_ephemeral_storage_kms_key_id = aws_kms_key.service["ecs"].arn }
  }
  tags = local.tags
}
resource "aws_ecs_task_definition" "api" {
  family                   = "${var.name}-api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "256"
  memory                   = "512"
  execution_role_arn       = aws_iam_role.service["execution"].arn
  task_role_arn            = aws_iam_role.service["task"].arn
  container_definitions = jsonencode([{
    name                   = "api", image = var.image, essential = true, user = "10001",
    readonlyRootFilesystem = true,
    linuxParameters        = { capabilities = { drop = ["ALL"] } },
    portMappings           = [{ containerPort = 8000, protocol = "tcp" }],
    environment = [
      { name = "DJANGO_SETTINGS_MODULE", value = "config.settings_aws" },
      { name = "DJANGO_ALLOWED_HOSTS", value = "${var.domain},${var.origin_domain}" },
      { name = "PGHOST", value = aws_db_instance.main.address },
      { name = "PGDATABASE", value = "fleetsec" },
      { name = "PGSSLMODE", value = "verify-full" },
      { name = "PGSSLROOTCERT", value = "/app/rds-ca.pem" }
    ],
    secrets = [
      { name = "PGUSER", valueFrom = "${aws_secretsmanager_secret.app.arn}:username::" },
      { name = "PGPASSWORD", valueFrom = "${aws_secretsmanager_secret.app.arn}:password::" },
      { name = "DJANGO_SECRET_KEY", valueFrom = aws_secretsmanager_secret.django.arn }
    ],
    logConfiguration = { logDriver = "awslogs", options = {
      awslogs-group  = aws_cloudwatch_log_group.main["ecs"].name,
      awslogs-region = var.region, awslogs-stream-prefix = "api"
    } },
    healthCheck = { command = ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz/',timeout=3)"], interval = 30, timeout = 5, retries = 3, startPeriod = 60 }
  }])
  tags = local.tags
}
resource "aws_ecs_service" "api" {
  name                               = "${var.name}-api"
  cluster                            = aws_ecs_cluster.main.id
  task_definition                    = aws_ecs_task_definition.api.arn
  desired_count                      = 2
  launch_type                        = "FARGATE"
  platform_version                   = "LATEST"
  enable_execute_command             = false
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = [for k, s in aws_subnet.layer : s.id if local.subnets[k].layer == "app"]
    security_groups  = [aws_security_group.service["app"].id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.api.arn
    container_name   = "api"
    container_port   = 8000
  }
  depends_on = [aws_lb_listener.https, aws_lb_listener_rule.origin, aws_iam_role_policy.execution]
  tags       = local.tags
}
resource "aws_lb" "public" {
  #checkov:skip=CKV2_AWS_76:Plan graph cannot link the new ALB through a child-module WAF ARN. See infra/checks/exceptions.json.
  name                       = var.name
  internal                   = false
  load_balancer_type         = "application"
  subnets                    = [for k, s in aws_subnet.layer : s.id if local.subnets[k].layer == "public"]
  security_groups            = [aws_security_group.service["alb"].id]
  drop_invalid_header_fields = true
  enable_deletion_protection = true
  desync_mitigation_mode     = "strictest"
  access_logs {
    bucket  = aws_s3_bucket.main["alb"].id
    enabled = true
  }
  depends_on = [aws_s3_bucket_policy.main]
  tags       = local.tags
}
resource "aws_lb_target_group" "api" {
  #checkov:skip=CKV_AWS_378:HTTP only inside private app subnets on port 8000 from ALB SG; viewer and origin connections require TLS. See infra/checks/exceptions.json.
  name        = "${var.name}-api"
  vpc_id      = aws_vpc.main.id
  target_type = "ip"
  port        = 8000
  protocol    = "HTTP"
  health_check {
    path    = "/healthz/"
    matcher = "200"
  }
}
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.public.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.alb_certificate_arn
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      status_code  = "403"
      message_body = "Forbidden"
    }
  }
}
resource "aws_lb_listener_rule" "origin" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 10
  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn
  }
  condition {
    http_header {
      http_header_name = "X-FleetSec-Origin"
      values           = [var.origin_header]
    }
  }
}
resource "aws_route53_record" "origin" {
  zone_id = var.zone_id
  name    = var.origin_domain
  type    = "A"
  alias {
    name                   = aws_lb.public.dns_name
    zone_id                = aws_lb.public.zone_id
    evaluate_target_health = true
  }
}
resource "aws_route53_record" "edge" {
  zone_id = var.zone_id
  name    = var.domain
  type    = "A"
  alias {
    name                   = aws_cloudfront_distribution.api.domain_name
    zone_id                = aws_cloudfront_distribution.api.hosted_zone_id
    evaluate_target_health = false
  }
}
resource "aws_cloudfront_distribution" "api" {
  #checkov:skip=CKV2_AWS_47:Plan graph cannot link the distribution through a child-module WAF ARN. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_374:WAF enforces CO PE US and narrow geography-only exceptions; duplicate CDN geofilter would prevent those exceptions. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_310:One Multi-AZ ALB origin; automatic CloudFront failover cannot recover API writes. See infra/checks/exceptions.json.
  #checkov:skip=CKV_AWS_305:API paths have no default index document. See infra/checks/exceptions.json.
  enabled         = true
  aliases         = [var.domain]
  web_acl_id      = module.edge_waf.arn
  is_ipv6_enabled = true
  http_version    = "http2and3"
  origin {
    domain_name = var.origin_domain
    origin_id   = "alb"
    custom_header {
      name  = "X-FleetSec-Origin"
      value = var.origin_header
    }
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
  default_cache_behavior {
    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.client_ip.arn
    }
    response_headers_policy_id = aws_cloudfront_response_headers_policy.security.id
    target_origin_id           = "alb"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods             = ["GET", "HEAD"]
    min_ttl                    = 0
    default_ttl                = 0
    max_ttl                    = 0
    forwarded_values {
      query_string = true
      headers      = ["*"]
      cookies { forward = "all" }
    }
  }
  restrictions {
    geo_restriction { restriction_type = "none" }
  }
  viewer_certificate {
    acm_certificate_arn      = var.edge_certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
  logging_config {
    bucket          = aws_s3_bucket.main["cdn"].bucket_domain_name
    prefix          = "cloudfront/"
    include_cookies = false
  }
  depends_on = [aws_s3_bucket_ownership_controls.main]
  tags       = local.tags
}

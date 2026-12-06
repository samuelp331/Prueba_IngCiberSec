locals {
  subnets = merge([for layer, offset in { public = 0, app = 10, data = 20 } : {
    for i, az in var.azs : "${layer}-${i}" => { layer = layer, az = az, cidr = "10.42.${offset + i}.0/24" }
  }]...)
}
resource "aws_vpc" "main" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = local.tags
}
resource "aws_default_security_group" "closed" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "layer" {
  for_each                = local.subnets
  vpc_id                  = aws_vpc.main.id
  availability_zone       = each.value.az
  cidr_block              = each.value.cidr
  map_public_ip_on_launch = false
  tags                    = merge(local.tags, { Layer = each.value.layer })
}
resource "aws_internet_gateway" "public" { vpc_id = aws_vpc.main.id }
resource "aws_route_table" "layer" {
  for_each = toset(["public", "app", "data"])
  vpc_id   = aws_vpc.main.id
  tags     = merge(local.tags, { Layer = each.key })
}
resource "aws_route" "public" {
  route_table_id         = aws_route_table.layer["public"].id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.public.id
}
resource "aws_route_table_association" "layer" {
  for_each       = local.subnets
  subnet_id      = aws_subnet.layer[each.key].id
  route_table_id = aws_route_table.layer[each.value.layer].id
}
resource "aws_network_acl" "data" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = [for k, s in aws_subnet.layer : s.id if local.subnets[k].layer == "data"]
  tags       = local.tags
}
resource "aws_network_acl_rule" "data_in" {
  for_each       = { for k, s in local.subnets : k => s if s.layer == "app" }
  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + index(var.azs, each.value.az)
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = each.value.cidr
  from_port      = 5432
  to_port        = 5432
}
resource "aws_network_acl_rule" "data_reply" {
  for_each       = { for k, s in local.subnets : k => s if s.layer == "app" }
  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + index(var.azs, each.value.az)
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = each.value.cidr
  from_port      = 1024
  to_port        = 65535
}
resource "aws_security_group" "service" {
  #checkov:skip=CKV2_AWS_5:Plan graph cannot link unknown SG IDs to new workload resources. See infra/checks/exceptions.json.
  for_each    = toset(["alb", "app", "data", "endpoints", "rotation"])
  name        = "${var.name}-${each.key}"
  description = "FleetSec ${each.key}; explicit least-privilege rules only"
  vpc_id      = aws_vpc.main.id
  tags        = local.tags
}
locals {
  sg_links = {
    alb_app            = { from = "alb", to = "app", port = 8000 },
    app_db             = { from = "app", to = "data", port = 5432 },
    rotation_db        = { from = "rotation", to = "data", port = 5432 },
    app_endpoints      = { from = "app", to = "endpoints", port = 443 },
    rotation_endpoints = { from = "rotation", to = "endpoints", port = 443 }
  }
}
resource "aws_vpc_security_group_ingress_rule" "link" {
  for_each                     = local.sg_links
  security_group_id            = aws_security_group.service[each.value.to].id
  referenced_security_group_id = aws_security_group.service[each.value.from].id
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
  description                  = each.key
}
resource "aws_vpc_security_group_egress_rule" "link" {
  for_each                     = local.sg_links
  security_group_id            = aws_security_group.service[each.value.from].id
  referenced_security_group_id = aws_security_group.service[each.value.to].id
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
  description                  = each.key
}
resource "aws_vpc_security_group_ingress_rule" "cloudfront" {
  security_group_id = aws_security_group.service["alb"].id
  prefix_list_id    = var.cloudfront_prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "Only CloudFront origin-facing addresses"
}
resource "aws_vpc_security_group_egress_rule" "s3" {
  security_group_id = aws_security_group.service["app"].id
  prefix_list_id    = var.s3_prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "ECR layers via S3 gateway endpoint"
}
resource "aws_vpc_endpoint" "interface" {
  policy              = local.endpoint_policies[each.key]
  for_each            = toset(["ecr.api", "ecr.dkr", "logs", "secretsmanager", "ecs"])
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = [for k, s in aws_subnet.layer : s.id if local.subnets[k].layer == "app"]
  security_group_ids  = [aws_security_group.service["endpoints"].id]
  tags                = local.tags
}
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.layer["app"].id]
  policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect   = "Allow", Principal = "*", Action = ["s3:GetObject"],
    Resource = "arn:aws:s3:::prod-${var.region}-starport-layer-bucket/*"
  }] })
}
resource "aws_flow_log" "cloudwatch" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.main["flow"].arn
  iam_role_arn         = aws_iam_role.service["flow"].arn
}
resource "aws_flow_log" "s3" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "${aws_s3_bucket.main["telemetry"].arn}/flow"
  depends_on           = [aws_s3_bucket_policy.main]
}

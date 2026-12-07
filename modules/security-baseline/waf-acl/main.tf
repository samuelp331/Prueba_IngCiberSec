terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.22.1" }
  }
}
variable "name" { type = string }
variable "scope" { type = string }
variable "region" { type = string }
variable "account_id" { type = string }
variable "admins" { type = list(string) }
variable "geo_exception_cidrs" { type = list(string) }
resource "aws_wafv2_ip_set" "geo_exceptions" {
  name               = "${var.name}-geo-exceptions"
  scope              = var.scope
  ip_address_version = "IPV4"
  addresses          = var.geo_exception_cidrs
  description        = "Geography only; never bypasses managed rules or authentication throttling"
}
resource "aws_wafv2_web_acl" "main" {
  name  = var.name
  scope = var.scope
  default_action {
    allow {}
  }
  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 10
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSManagedRulesSQLiRuleSet"
      sampled_requests_enabled   = false
    }
  }
  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 20
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSManagedRulesKnownBadInputsRuleSet"
      sampled_requests_enabled   = false
    }
  }
  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 30
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
        # W-COUNT-01 (2026-12-07, samuelp331): Incidente y AccionIncidente admiten
        # descripcion de 5000 caracteres; un JSON valido con acentos o escapes \uXXXX supera
        # el limite de 8 KB de esta regla. Se registra en COUNT y la API valida longitudes
        # tras autenticar. Las demas reglas del grupo siguen en BLOCK. Ver infra/README.md.
        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSManagedRulesCommonRuleSet"
      sampled_requests_enabled   = false
    }
  }
  rule {
    name     = "AuthenticationRate"
    priority = 40
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit                 = 1000
        evaluation_window_sec = 300
        aggregate_key_type    = var.scope == "CLOUDFRONT" ? "IP" : "FORWARDED_IP"
        dynamic "forwarded_ip_config" {
          for_each = var.scope == "REGIONAL" ? [1] : []
          content {
            header_name       = "x-fleetsec-client-ip"
            fallback_behavior = "MATCH"
          }
        }
        scope_down_statement {
          regex_match_statement {
            regex_string = "^/api/token(/refresh)?/?$"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "URL_DECODE"
            }
            text_transformation {
              priority = 1
              type     = "NORMALIZE_PATH"
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AuthenticationRate"
      sampled_requests_enabled   = false
    }
  }
  rule {
    name     = "Geography"
    priority = 50
    action {
      block {}
    }
    statement {
      not_statement {
        statement {
          or_statement {
            statement {
              geo_match_statement {
                country_codes = ["CO", "PE", "US"]
                dynamic "forwarded_ip_config" {
                  for_each = var.scope == "REGIONAL" ? [1] : []
                  content {
                    header_name       = "x-fleetsec-client-ip"
                    fallback_behavior = "NO_MATCH"
                  }
                }
              }
            }
            statement {
              ip_set_reference_statement {
                arn = aws_wafv2_ip_set.geo_exceptions.arn
                dynamic "ip_set_forwarded_ip_config" {
                  for_each = var.scope == "REGIONAL" ? [1] : []
                  content {
                    header_name       = "x-fleetsec-client-ip"
                    fallback_behavior = "NO_MATCH"
                    position          = "FIRST"
                  }
                }
              }
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "Geography"
      sampled_requests_enabled   = false
    }
  }
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = var.name
    sampled_requests_enabled   = false
  }
}
resource "aws_kms_key" "logs" {
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Sid = "KeyAdministration", Effect = "Allow", Principal = { AWS = var.admins }, Resource = "*", Action = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy", "kms:EnableKey", "kms:DisableKey", "kms:EnableKeyRotation", "kms:DisableKeyRotation", "kms:GetKeyRotationStatus", "kms:UpdateKeyDescription", "kms:TagResource", "kms:UntagResource", "kms:ListResourceTags", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"] },
    { Effect = "Allow", Principal = { Service = "logs.${var.region}.amazonaws.com" }, Resource = "*", Action = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncryptFrom", "kms:ReEncryptTo", "kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"], Condition = { ArnEquals = { "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${var.region}:${var.account_id}:log-group:aws-waf-logs-${var.name}" } } }
  ] })
}
resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${var.name}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
}
resource "aws_wafv2_web_acl_logging_configuration" "main" {
  resource_arn            = aws_wafv2_web_acl.main.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]
  redacted_fields {
    single_header { name = "authorization" }
  }
  redacted_fields {
    single_header { name = "cookie" }
  }
  redacted_fields {
    single_header { name = "x-fleetsec-origin" }
  }
  redacted_fields {
    query_string {}
  }
}
output "arn" { value = aws_wafv2_web_acl.main.arn }

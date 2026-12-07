variable "name" { type = string }
variable "account_id" { type = string }
variable "region" { type = string }
variable "regions" {
  description = "Complete approved regional scope, reconciled with enabled_regions before deployment."
  type        = set(string)
}
variable "enabled_regions" {
  description = "Explicit account inventory; fictional in the offline example. No AWS discovery during plan."
  type        = set(string)
  validation {
    condition     = var.enabled_regions == var.regions && contains(var.regions, var.region)
    error_message = "Every enabled region in the declared scope must be covered, including the workload region."
  }
}
variable "azs" {
  type = list(string)
  validation {
    condition     = length(distinct(var.azs)) == 2 && alltrue([for az in var.azs : startswith(az, var.region)])
    error_message = "Supply two distinct AZs in the workload region."
  }
}
variable "kms_admin_arns" {
  type = list(string)
  validation {
    condition     = length(var.kms_admin_arns) > 0 && alltrue([for arn in var.kms_admin_arns : can(regex("^arn:aws:iam::[0-9]{12}:role/[^*]+$", arn))])
    error_message = "Explicit IAM administrator role ARNs are required."
  }
}
variable "cloudfront_prefix_list_id" { type = string }
variable "s3_prefix_list_id" { type = string }
variable "alb_certificate_arn" { type = string }
variable "edge_certificate_arn" { type = string }
variable "domain" { type = string }
variable "origin_domain" { type = string }
variable "zone_id" { type = string }
variable "origin_header" {
  type      = string
  sensitive = true
  validation {
    condition     = length(var.origin_header) >= 32
    error_message = "Use an independently generated origin credential of at least 32 characters."
  }
}
variable "image" { type = string }
variable "repository_arn" { type = string }
variable "rotation_zip" { type = string }
variable "alert_email" { type = string }
variable "geo_exception_cidrs" {
  type    = list(string)
  default = []
  validation {
    condition     = alltrue([for cidr in var.geo_exception_cidrs : can(cidrnetmask(cidr)) && try(tonumber(split("/", cidr)[1]) >= 28, false)])
    error_message = "Geographic exceptions must be IPv4 /28 or narrower and reviewed in the exception register."
  }
}
locals {
  tags         = { Project = "FleetSec", ManagedBy = "Terraform", Scope = "deliverable-03" }
  bucket_names = { for name in ["audit", "telemetry", "uploads", "access", "alb", "cdn"] : name => "${var.name}-${var.account_id}-${name}" }
  bucket_arns  = { for name, value in local.bucket_names : name => "arn:aws:s3:::${value}" }
  log_arn      = "arn:aws:logs:${var.region}:${var.account_id}:log-group:/fleetsec/${var.name}"
  trail_arn    = "arn:aws:cloudtrail:${var.region}:${var.account_id}:trail/${var.name}"
  service_arn  = "arn:aws:ecs:${var.region}:${var.account_id}:service/${var.name}/${var.name}-api"
  role_arns    = { for role in ["execution", "task", "rotation", "flow", "trail", "malware"] : role => "arn:aws:iam::${var.account_id}:role/${var.name}-${role}" }
}

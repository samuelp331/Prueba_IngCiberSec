# GuardDuty Threat Intel Set — carga vía Terraform.
# El archivo threat-intel-set.txt (una IP/CIDR por línea) se publica en un bucket
# S3 cifrado con una CMK propia y se referencia desde el ThreatIntelSet del
# detector de GuardDuty.

variable "guardduty_detector_id" {
  description = "ID del detector GuardDuty de la cuenta/región"
  type        = string
}

variable "ti_bucket_name" {
  description = "Bucket S3 donde se aloja el feed de indicadores"
  type        = string
  default     = "fleetsec-threat-intel"
}

variable "access_log_bucket" {
  description = "Bucket de access logs S3 existente (p. ej. el de security-baseline)"
  type        = string
}

variable "kms_admin_arns" {
  description = "ARNs IAM explícitos que administran la CMK del feed (sin comodines)"
  type        = list(string)
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  key_admin_actions = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy", "kms:EnableKey", "kms:DisableKey",
    "kms:EnableKeyRotation", "kms:GetKeyRotationStatus", "kms:TagResource", "kms:UntagResource",
  "kms:ListResourceTags", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:Encrypt", "kms:GenerateDataKey", "kms:Decrypt"]
  guardduty_role = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty"
}

# CMK dedicada al feed: principales y acciones explícitos, sin Principal "*" ni kms:*.
# Resource "*" en una key policy significa "esta clave" (no admite otro valor).
resource "aws_kms_key" "ti" {
  description             = "FleetSec GuardDuty threat intel feed"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ExplicitKeyAdministrators"
        Effect    = "Allow"
        Principal = { AWS = var.kms_admin_arns }
        Action    = local.key_admin_actions
        Resource  = "*"
      },
      {
        Sid       = "GuardDutyReadsFeed"
        Effect    = "Allow"
        Principal = { AWS = local.guardduty_role }
        Action    = ["kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:ViaService" = "s3.${data.aws_partition.current.dns_suffix}" } }
      }
    ]
  })
}

resource "aws_s3_bucket" "ti" {
  #checkov:skip=CKV_AWS_144:El feed es regenerable desde Git (fuente de verdad); replicarlo no aporta recuperación. Ver docs/SUPPRESSIONS.md.
  #checkov:skip=CKV2_AWS_62:Un único objeto gestionado por Terraform; los cambios quedan en CloudTrail. Ver docs/SUPPRESSIONS.md.
  bucket = var.ti_bucket_name
}

resource "aws_s3_bucket_public_access_block" "ti" {
  bucket                  = aws_s3_bucket.ti.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "ti" {
  bucket = aws_s3_bucket.ti.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "ti" {
  bucket = aws_s3_bucket.ti.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.ti.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "ti" {
  bucket = aws_s3_bucket.ti.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Las versiones previas del feed se conservan 90 días para auditoría.
resource "aws_s3_bucket_lifecycle_configuration" "ti" {
  bucket = aws_s3_bucket.ti.id
  rule {
    id     = "expire-old-feed-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_logging" "ti" {
  bucket        = aws_s3_bucket.ti.id
  target_bucket = var.access_log_bucket
  target_prefix = "threat-intel/"
}

# Sube el archivo de indicadores; source_hash fuerza la actualización cuando cambia
# (etag no sirve con SSE-KMS porque deja de ser el MD5 del contenido).
resource "aws_s3_object" "ti_feed" {
  bucket      = aws_s3_bucket.ti.id
  key         = "guardduty/threat-intel-set.txt"
  source      = "${path.module}/threat-intel-set.txt"
  source_hash = filemd5("${path.module}/threat-intel-set.txt")
  kms_key_id  = aws_kms_key.ti.arn

  depends_on = [aws_s3_bucket_server_side_encryption_configuration.ti]
}

resource "aws_guardduty_threatintelset" "fleetsec_tor" {
  detector_id = var.guardduty_detector_id
  name        = "FleetSec-Tor-Exit-and-C2"
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_bucket.ti.id}/${aws_s3_object.ti_feed.key}"
  activate    = true
}

output "threatintelset_id" {
  value = aws_guardduty_threatintelset.fleetsec_tor.id
}

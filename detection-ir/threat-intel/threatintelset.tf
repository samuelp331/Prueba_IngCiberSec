# GuardDuty Threat Intel Set — carga vía Terraform.
# El archivo threat-intel-set.txt (una IP/CIDR por línea) se publica en un bucket
# S3 y se referencia desde el ThreatIntelSet del detector de GuardDuty.

variable "guardduty_detector_id" {
  description = "ID del detector GuardDuty de la cuenta/región"
  type        = string
}

variable "ti_bucket_name" {
  description = "Bucket S3 donde se aloja el feed de indicadores"
  type        = string
  default     = "fleetsec-threat-intel"
}

resource "aws_s3_bucket" "ti" {
  bucket = var.ti_bucket_name
}

resource "aws_s3_bucket_public_access_block" "ti" {
  bucket                  = aws_s3_bucket.ti.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Sube el archivo de indicadores; etag fuerza la actualización cuando cambia.
resource "aws_s3_object" "ti_feed" {
  bucket = aws_s3_bucket.ti.id
  key    = "guardduty/threat-intel-set.txt"
  source = "${path.module}/threat-intel-set.txt"
  etag   = filemd5("${path.module}/threat-intel-set.txt")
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

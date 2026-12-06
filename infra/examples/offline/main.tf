terraform {
  required_version = "= 1.13.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.22.1" }
  }
  backend "local" {}
}
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "OFFLINE_NOT_A_CREDENTIAL"
  secret_key                  = "OFFLINE_NOT_A_CREDENTIAL"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
provider "aws" {
  alias                       = "edge"
  region                      = "us-east-1"
  access_key                  = "OFFLINE_NOT_A_CREDENTIAL"
  secret_key                  = "OFFLINE_NOT_A_CREDENTIAL"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
module "baseline" {
  source                    = "../../../modules/security-baseline"
  providers                 = { aws = aws, aws.edge = aws.edge }
  name                      = "fleetsec-offline"
  account_id                = "111122223333"
  region                    = "us-east-1"
  regions                   = ["us-east-1", "us-west-2"]
  enabled_regions           = ["us-east-1", "us-west-2"]
  azs                       = ["us-east-1a", "us-east-1b"]
  kms_admin_arns            = ["arn:aws:iam::111122223333:role/FictionalTerraformAdmin"]
  cloudfront_prefix_list_id = "pl-0123456789abcdef0"
  s3_prefix_list_id         = "pl-0123456789abcdef1"
  alb_certificate_arn       = "arn:aws:acm:us-east-1:111122223333:certificate/00000000-0000-4000-8000-000000000001"
  edge_certificate_arn      = "arn:aws:acm:us-east-1:111122223333:certificate/00000000-0000-4000-8000-000000000002"
  domain                    = "fleetsec.example.invalid"
  origin_domain             = "origin.fleetsec.example.invalid"
  zone_id                   = "Z00000000000000000000"
  origin_header             = "OFFLINE-PLACEHOLDER-NEVER-DEPLOY-0000000000"
  image                     = "111122223333.dkr.ecr.us-east-1.amazonaws.com/fleetsec@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  repository_arn            = "arn:aws:ecr:us-east-1:111122223333:repository/fleetsec"
  rotation_zip              = "${path.module}/../../.build/rotation.zip"
  alert_email               = "security@example.invalid"
}

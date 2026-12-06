module "edge_waf" {
  source              = "./waf-acl"
  providers           = { aws = aws.edge }
  name                = "${var.name}-edge"
  scope               = "CLOUDFRONT"
  geo_exception_cidrs = var.geo_exception_cidrs
  account_id          = var.account_id
  admins              = var.kms_admin_arns
  region              = "us-east-1"
}
module "alb_waf" {
  source              = "./waf-acl"
  name                = "${var.name}-alb"
  scope               = "REGIONAL"
  geo_exception_cidrs = var.geo_exception_cidrs
  account_id          = var.account_id
  admins              = var.kms_admin_arns
  region              = var.region
}
resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = module.alb_waf.arn
}
resource "aws_cloudfront_function" "client_ip" {
  provider = aws.edge
  name     = "${var.name}-client-ip"
  runtime  = "cloudfront-js-2.0"
  comment  = "Overwrite the viewer-provided header with the CloudFront-observed viewer IP"
  publish  = true
  code     = <<-JS
    function handler(event) {
      var request = event.request;
      request.headers['x-fleetsec-client-ip'] = {value: event.viewer.ip};
      return request;
    }
  JS
}

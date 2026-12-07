output "regions" { value = var.regions }
output "database_secret_arn" { value = aws_secretsmanager_secret.app.arn }
output "rotation_function" { value = aws_lambda_function.rotation.function_name }
output "distribution_domain" { value = aws_cloudfront_distribution.api.domain_name }
output "alb_arn" { value = aws_lb.public.arn }

output "ecr_repository_url" {
  value = aws_ecr_repository.service.repository_url
}

output "artifacts_bucket" {
  value = aws_s3_bucket.artifacts.bucket
}

output "poller_function" {
  value = aws_lambda_function.poller.function_name
}

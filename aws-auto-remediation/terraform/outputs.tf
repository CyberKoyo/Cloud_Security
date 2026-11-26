output "logs_bucket" {
  value = aws_s3_bucket.logs.id
}

output "lambda_name" {
  value = aws_lambda_function.remediate.function_name
}

output "topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "log_group_name" {
  value = aws_cloudwatch_log_group.lambda.name
}

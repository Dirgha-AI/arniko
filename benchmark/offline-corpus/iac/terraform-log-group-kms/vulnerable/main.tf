resource "aws_cloudwatch_log_group" "app" {
  name              = "/arniko/app"
  retention_days    = 365
}

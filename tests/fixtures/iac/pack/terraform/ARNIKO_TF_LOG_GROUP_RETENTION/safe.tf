resource "aws_cloudwatch_log_group" "app" {
  name            = "/app/service"
  retention_days  = 365
}

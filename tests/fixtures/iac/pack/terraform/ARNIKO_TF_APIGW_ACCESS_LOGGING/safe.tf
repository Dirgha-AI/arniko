resource "aws_api_gateway_stage" "prod" {
  deployment_id = "abc123"
  rest_api_id   = "xyz789"
  stage_name    = "prod"

  access_log_settings {
    destination_arn = "arn:aws:logs:eu-west-1:111122223333:log-group:/aws/api/prod"
    format          = "$context.requestId $context.status"
  }
}

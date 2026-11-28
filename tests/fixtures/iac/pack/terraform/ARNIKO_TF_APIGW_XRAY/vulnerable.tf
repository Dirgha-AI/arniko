resource "aws_api_gateway_stage" "prod" {
  deployment_id         = "abc123"
  rest_api_id           = "xyz789"
  stage_name            = "prod"
  xray_tracing_enabled  = false
}

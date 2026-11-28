resource "aws_api_gateway_method_settings" "all" {
  rest_api_id = "xyz789"
  stage_name  = "prod"
  method_path = "*/*"

  settings {
    throttling_burst_limit = 50
  }
}

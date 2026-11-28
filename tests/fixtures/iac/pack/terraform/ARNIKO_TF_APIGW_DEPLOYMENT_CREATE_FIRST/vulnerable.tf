resource "aws_api_gateway_deployment" "api" {
  rest_api_id = "xyz789"

  lifecycle {
    create_before_destroy = false
  }
}

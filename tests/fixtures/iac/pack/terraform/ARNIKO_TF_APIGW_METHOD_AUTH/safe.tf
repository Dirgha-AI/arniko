resource "aws_api_gateway_method" "get" {
  rest_api_id   = "xyz789"
  resource_id   = "abc123"
  http_method   = "GET"
  authorization = "AWS_IAM"
}

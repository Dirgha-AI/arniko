resource "aws_apigatewayv2_route" "get" {
  api_id             = "abc123"
  route_key          = "GET /items"
  authorization_type = "JWT"
  authorizer_id      = "def456"
}

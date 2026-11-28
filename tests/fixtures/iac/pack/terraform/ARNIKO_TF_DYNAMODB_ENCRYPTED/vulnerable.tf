resource "aws_dynamodb_table" "fixture" {
  name         = "orders"
  billing_mode = "PAY_PER_REQUEST"

  server_side_encryption {
    enabled = false
  }
}

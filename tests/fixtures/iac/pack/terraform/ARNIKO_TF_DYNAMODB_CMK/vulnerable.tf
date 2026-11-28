resource "aws_dynamodb_table" "fixture" {
  name         = "orders"
  billing_mode = "PAY_PER_REQUEST"

  point_in_time_recovery {
    enabled = true
  }
}

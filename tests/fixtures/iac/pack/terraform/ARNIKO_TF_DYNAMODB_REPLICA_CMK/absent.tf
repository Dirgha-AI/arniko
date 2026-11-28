resource "aws_dynamodb_table_replica" "fixture" {
  global_table_arn = "arn:aws:dynamodb::123456789012:global-table/a1b2c3d4"
  region           = "eu-west-1"
}

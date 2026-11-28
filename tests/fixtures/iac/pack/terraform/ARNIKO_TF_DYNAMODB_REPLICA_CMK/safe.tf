resource "aws_dynamodb_table_replica" "fixture" {
  global_table_arn = "arn:aws:dynamodb::123456789012:global-table/a1b2c3d4"
  region           = "eu-west-1"
  kms_key_arn      = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}

resource "aws_timestreamwrite_database" "fixture" {
  database_name = "metrics"
  kms_key_id    = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}

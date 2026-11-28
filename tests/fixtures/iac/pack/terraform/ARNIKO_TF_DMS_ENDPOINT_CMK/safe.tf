resource "aws_dms_endpoint" "fixture" {
  endpoint_id  = "source"
  engine_name  = "postgres"
  kms_key_arn  = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}

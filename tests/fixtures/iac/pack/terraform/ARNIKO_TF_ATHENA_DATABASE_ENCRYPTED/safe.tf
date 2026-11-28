resource "aws_athena_database" "fixture" {
  name   = "analytics"
  bucket = "arniko-athena-results"

  encryption_configuration {
    encryption_option = "SSE_KMS"
    kms_key           = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }
}

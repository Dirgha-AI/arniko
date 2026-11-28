resource "aws_cloudtrail" "main" {
  name           = "main"
  s3_bucket_name = "audit-trail"
  kms_key_id     = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}

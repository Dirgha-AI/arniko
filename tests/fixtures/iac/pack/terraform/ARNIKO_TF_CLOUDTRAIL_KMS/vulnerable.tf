resource "aws_cloudtrail" "main" {
  name           = "main"
  s3_bucket_name = "audit-trail"
  comment        = "no kms key"
}

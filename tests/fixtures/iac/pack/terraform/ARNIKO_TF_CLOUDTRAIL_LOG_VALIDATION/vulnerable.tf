resource "aws_cloudtrail" "main" {
  name                          = "main"
  s3_bucket_name                = "audit-trail"
  enable_log_file_validation    = false
}

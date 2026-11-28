resource "aws_cloudtrail" "fixture" {
  name           = "trail"
  s3_bucket_name = "arniko-logs"
}

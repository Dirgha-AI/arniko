resource "aws_s3_bucket_public_access_block" "fixture" {
  bucket                  = "arniko-assets"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = false
  restrict_public_buckets = true
}

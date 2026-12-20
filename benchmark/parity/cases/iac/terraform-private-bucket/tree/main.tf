resource "aws_s3_bucket_public_access_block" "closed" {
  bucket                  = "arniko-parity-private"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

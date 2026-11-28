resource "aws_s3_bucket_lifecycle_configuration" "fixture" {
  bucket = "arniko-assets"

  rule {
    id     = "expire"
    status = "Enabled"

    expiration {
      days = 90
    }
  }
}

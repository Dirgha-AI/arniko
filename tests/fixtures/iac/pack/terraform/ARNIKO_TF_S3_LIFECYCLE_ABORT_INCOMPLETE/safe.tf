resource "aws_s3_bucket_lifecycle_configuration" "fixture" {
  bucket = "arniko-assets"

  rule {
    id     = "expire"
    status = "Enabled"

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_ownership_controls" "fixture" {
  bucket = "arniko-assets"

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

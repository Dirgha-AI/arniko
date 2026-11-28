resource "aws_s3_bucket" "fixture" {
  bucket = "arniko-assets"

  versioning {
    enabled = true
  }
}

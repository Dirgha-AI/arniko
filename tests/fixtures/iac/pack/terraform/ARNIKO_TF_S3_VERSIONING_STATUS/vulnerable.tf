resource "aws_s3_bucket_versioning" "reports" {
  bucket = "reports"

  versioning_configuration {
    status = "Suspended"
  }
}

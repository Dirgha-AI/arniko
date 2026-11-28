resource "aws_s3_bucket" "fixture" {
  bucket = "arniko-assets"
}
resource "aws_s3_bucket_versioning" "assets" {
  bucket = aws_s3_bucket.fixture.id

  versioning_configuration {
    status = "Enabled"
  }
}

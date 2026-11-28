resource "aws_s3_bucket" "fixture" {
  bucket = "arniko-assets"
}
resource "aws_s3_bucket_logging" "assets" {
  bucket        = aws_s3_bucket.fixture.id
  target_bucket = "arniko-logs"
  target_prefix = "access/"
}

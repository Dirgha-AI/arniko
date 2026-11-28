resource "aws_s3_bucket" "fixture" {
  bucket = "arniko-assets"
  acl    = "private"
}

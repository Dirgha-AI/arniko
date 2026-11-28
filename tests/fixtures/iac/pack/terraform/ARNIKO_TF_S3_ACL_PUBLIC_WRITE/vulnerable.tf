resource "aws_s3_bucket_acl" "fixture" {
  bucket = "arniko-assets"
  acl    = "public-read-write"
}

resource "aws_s3_bucket" "exports" {
  bucket = "arniko-customer-exports"
  acl    = "public-read"

  tags = {
    Team = "data"
  }
}

resource "aws_s3_bucket_object" "index" {
  bucket = aws_s3_bucket.exports.id
  key    = "index.html"
  source = "index.html"
}

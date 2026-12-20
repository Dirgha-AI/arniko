# A bucket anyone can read: the ACL is the misconfiguration.
resource "aws_s3_bucket" "public" {
  bucket = "arniko-iac-parity"
  acl    = "public-read"
}

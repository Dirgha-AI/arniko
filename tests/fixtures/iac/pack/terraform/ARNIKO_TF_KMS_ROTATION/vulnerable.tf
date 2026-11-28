resource "aws_kms_key" "fixture" {
  description         = "logs"
  enable_key_rotation = false
}

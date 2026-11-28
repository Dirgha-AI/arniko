resource "aws_kms_key" "fixture" {
  description = "logs"
  is_enabled  = false
}

resource "aws_cloudwatch_log_group" "fixture" {
  name       = "/arniko/app"
  kms_key_id = ""
}

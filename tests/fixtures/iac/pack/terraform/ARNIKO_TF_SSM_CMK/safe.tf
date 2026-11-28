resource "aws_ssm_parameter" "fixture" {
  name   = "/arniko/database/password"
  type   = "SecureString"
  value  = "changeme"
  key_id = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}

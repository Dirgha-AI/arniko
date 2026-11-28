resource "aws_ssm_parameter" "fixture" {
  name  = "/arniko/database/password"
  type  = "String"
  value = "changeme"
}

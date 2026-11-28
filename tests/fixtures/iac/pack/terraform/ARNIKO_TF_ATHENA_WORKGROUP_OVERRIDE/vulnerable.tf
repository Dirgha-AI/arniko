resource "aws_athena_workgroup" "fixture" {
  name = "analytics"

  configuration {
    enforce_workgroup_configuration = false
  }
}

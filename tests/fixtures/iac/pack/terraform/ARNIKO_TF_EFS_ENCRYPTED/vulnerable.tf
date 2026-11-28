resource "aws_efs_file_system" "fixture" {
  creation_token = "shared"
  encrypted      = false
}

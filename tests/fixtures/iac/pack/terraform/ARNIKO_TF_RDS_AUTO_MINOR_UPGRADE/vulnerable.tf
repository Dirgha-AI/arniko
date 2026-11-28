resource "aws_db_instance" "fixture" {
  engine                   = "postgres"
  auto_minor_version_upgrade = false
}

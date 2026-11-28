resource "aws_db_instance" "fixture" {
  engine                               = "postgres"
  iam_database_authentication_enabled = false
}

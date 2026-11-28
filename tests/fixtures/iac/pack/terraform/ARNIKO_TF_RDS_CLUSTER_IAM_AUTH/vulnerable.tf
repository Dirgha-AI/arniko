resource "aws_rds_cluster" "fixture" {
  engine                               = "aurora-postgresql"
  iam_database_authentication_enabled = false
}

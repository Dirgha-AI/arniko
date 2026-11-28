resource "aws_rds_cluster" "fixture" {
  engine            = "aurora-postgresql"
  storage_encrypted = true
}

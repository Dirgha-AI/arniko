resource "aws_rds_cluster" "fixture" {
  engine              = "aurora-postgresql"
  deletion_protection = false
}

resource "aws_db_instance" "fixture" {
  engine                  = "postgres"
  backup_retention_period = 7
}

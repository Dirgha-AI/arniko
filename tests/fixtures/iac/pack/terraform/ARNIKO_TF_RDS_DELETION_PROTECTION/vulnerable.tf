resource "aws_db_instance" "fixture" {
  engine              = "postgres"
  deletion_protection = false
}

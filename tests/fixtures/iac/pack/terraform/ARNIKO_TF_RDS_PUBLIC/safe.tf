resource "aws_db_instance" "fixture" {
  engine              = "postgres"
  publicly_accessible = false
}

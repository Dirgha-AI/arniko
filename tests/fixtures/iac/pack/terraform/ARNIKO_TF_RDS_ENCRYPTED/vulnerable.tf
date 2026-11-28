resource "aws_db_instance" "fixture" {
  engine            = "postgres"
  storage_encrypted = false
}

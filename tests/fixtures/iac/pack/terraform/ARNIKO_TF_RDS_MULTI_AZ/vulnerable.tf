resource "aws_db_instance" "fixture" {
  engine   = "postgres"
  multi_az = false
}

resource "aws_db_instance" "fixture" {
  engine              = "postgres"
  monitoring_interval = 60
}

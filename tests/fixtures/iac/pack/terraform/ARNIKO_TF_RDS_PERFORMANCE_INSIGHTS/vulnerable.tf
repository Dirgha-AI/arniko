resource "aws_db_instance" "fixture" {
  engine                       = "postgres"
  performance_insights_enabled = false
}

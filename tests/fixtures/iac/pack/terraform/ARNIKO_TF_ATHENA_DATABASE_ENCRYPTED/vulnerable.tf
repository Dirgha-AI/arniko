resource "aws_athena_database" "fixture" {
  name   = "analytics"
  bucket = "arniko-athena-results"
}

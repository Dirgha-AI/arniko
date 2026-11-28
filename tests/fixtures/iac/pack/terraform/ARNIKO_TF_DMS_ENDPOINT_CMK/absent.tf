resource "aws_dms_endpoint" "fixture" {
  endpoint_id = "source"
  engine_name = "postgres"
}

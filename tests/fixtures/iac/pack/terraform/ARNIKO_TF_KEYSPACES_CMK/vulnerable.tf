resource "aws_keyspaces_table" "fixture" {
  keyspace_name = "events"
  table_name    = "orders"

  encryption_specification {
    type = "AWS_OWNED_KMS_KEY"
  }
}

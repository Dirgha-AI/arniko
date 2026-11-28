resource "aws_keyspaces_table" "fixture" {
  keyspace_name = "events"
  table_name    = "orders"
}

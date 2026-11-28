resource "aws_keyspaces_table" "fixture" {
  keyspace_name = "events"
  table_name    = "orders"

  encryption_specification {
    type                = "CUSTOMER_MANAGED_KMS_KEY"
    kms_key_identifier  = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }
}

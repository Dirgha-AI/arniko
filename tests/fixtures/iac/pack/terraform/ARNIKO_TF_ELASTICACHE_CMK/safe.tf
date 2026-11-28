resource "aws_elasticache_replication_group" "fixture" {
  replication_group_id       = "sessions"
  at_rest_encryption_enabled = true
  kms_key_id                 = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}

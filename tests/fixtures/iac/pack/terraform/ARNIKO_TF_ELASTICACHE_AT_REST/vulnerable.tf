resource "aws_elasticache_replication_group" "fixture" {
  replication_group_id          = "sessions"
  at_rest_encryption_enabled    = false
}

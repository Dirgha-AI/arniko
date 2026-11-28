resource "aws_elasticache_replication_group" "fixture" {
  replication_group_id       = "sessions"
  transit_encryption_enabled = false
}

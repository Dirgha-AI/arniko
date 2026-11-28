resource "aws_elasticache_replication_group" "fixture" {
  replication_group_id        = "sessions"
  automatic_failover_enabled = false
}

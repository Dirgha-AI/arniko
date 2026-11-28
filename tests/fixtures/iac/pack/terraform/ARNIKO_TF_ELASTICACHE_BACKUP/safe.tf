resource "aws_elasticache_cluster" "fixture" {
  cluster_id               = "sessions"
  engine                   = "redis"
  snapshot_retention_limit = 5
}

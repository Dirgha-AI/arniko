resource "aws_elasticache_cluster" "fixture" {
  cluster_id        = "sessions"
  engine            = "redis"
  subnet_group_name = "sessions-subnets"
}

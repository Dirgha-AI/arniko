resource "aws_neptune_cluster" "fixture" {
  cluster_identifier              = "graph"
  enable_cloudwatch_logs_exports  = ["audit"]
}

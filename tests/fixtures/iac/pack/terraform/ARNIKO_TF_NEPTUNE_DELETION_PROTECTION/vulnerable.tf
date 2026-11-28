resource "aws_neptune_cluster" "fixture" {
  cluster_identifier  = "graph"
  deletion_protection = false
}

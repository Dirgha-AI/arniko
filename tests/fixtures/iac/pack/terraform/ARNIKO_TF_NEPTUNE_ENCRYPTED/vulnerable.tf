resource "aws_neptune_cluster" "fixture" {
  cluster_identifier = "graph"
  storage_encrypted  = false
}

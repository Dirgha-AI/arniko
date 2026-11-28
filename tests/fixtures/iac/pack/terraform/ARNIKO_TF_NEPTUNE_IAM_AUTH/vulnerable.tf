resource "aws_neptune_cluster" "fixture" {
  cluster_identifier                  = "graph"
  iam_database_authentication_enabled = false
}

resource "aws_redshift_cluster" "fixture" {
  cluster_identifier = "warehouse"
  node_type          = "dc2.large"
  encrypted          = false
}

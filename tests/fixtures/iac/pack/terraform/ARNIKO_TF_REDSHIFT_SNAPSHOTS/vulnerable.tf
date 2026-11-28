resource "aws_redshift_cluster" "fixture" {
  cluster_identifier                = "warehouse"
  automated_snapshot_retention_period = 0
}

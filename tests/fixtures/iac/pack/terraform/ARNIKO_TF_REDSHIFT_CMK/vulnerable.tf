resource "aws_redshift_cluster" "fixture" {
  cluster_identifier = "warehouse"
  encrypted          = true
}

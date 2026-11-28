resource "aws_redshift_cluster" "fixture" {
  cluster_identifier  = "warehouse"
  publicly_accessible = false
}

resource "aws_redshift_cluster" "fixture" {
  cluster_identifier       = "warehouse"
  node_type                = "dc2.large"
  cluster_subnet_group_name = "warehouse-subnets"
}

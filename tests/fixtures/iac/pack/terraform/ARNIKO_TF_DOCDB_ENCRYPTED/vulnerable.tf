resource "aws_docdb_cluster" "fixture" {
  cluster_identifier = "docs"
  storage_encrypted  = false
}

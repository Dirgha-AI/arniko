resource "aws_msk_cluster" "fixture" {
  cluster_name  = "events"
  kafka_version = "3.5.1"
}

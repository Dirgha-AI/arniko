resource "aws_msk_cluster" "fixture" {
  cluster_name  = "events"
  kafka_version = "3.5.1"

  broker_node_group_info {
    connectivity_info {
      public_access {
        type = "SERVICE_PROVIDED_EIPS"
      }
    }
  }
}

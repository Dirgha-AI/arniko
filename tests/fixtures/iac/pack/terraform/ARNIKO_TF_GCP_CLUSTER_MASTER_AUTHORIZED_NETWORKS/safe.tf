resource "google_container_cluster" "gcp-cluster-master-authorized-networks" {
  master_authorized_networks_config {
    cidr_blocks {
      cidr_block   = "203.0.113.0/24"
      display_name = "office"
    }
  }
}

resource "google_container_cluster" "gcp-cluster-private-nodes" {
  private_cluster_config {
    enable_private_nodes = false
  }
}

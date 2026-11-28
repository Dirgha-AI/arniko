resource "google_container_cluster" "gcp-cluster-network-policy" {
  network_policy {
    enabled = false
  }
}

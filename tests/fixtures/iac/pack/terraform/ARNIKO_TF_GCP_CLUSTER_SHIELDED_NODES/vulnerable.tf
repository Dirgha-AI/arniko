resource "google_container_cluster" "gcp-cluster-shielded-nodes" {
  enable_shielded_nodes = false
}
